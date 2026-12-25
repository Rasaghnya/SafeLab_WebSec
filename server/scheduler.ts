import crypto from 'node:crypto';
import { db } from './db.ts';
import { validateAndResolveTarget } from './safety.ts';
import { initiateScan } from './scanner/assessmentEngine.ts';
import type { ScanScheduleRecord, ScanType, ScheduleFrequency } from './types.ts';

const CHECK_INTERVAL_MS = 30_000;
let schedulerTimer: NodeJS.Timeout | null = null;
let tickInFlight = false;

export function computeNextRunUtc(
  frequency: ScheduleFrequency,
  runHourUtc: number,
  dayOfWeek: number | null,
  fromDate: Date = new Date()
): string {
  const safeHour = Math.min(23, Math.max(0, Math.floor(runHourUtc)));
  const candidate = new Date(
    Date.UTC(
      fromDate.getUTCFullYear(),
      fromDate.getUTCMonth(),
      fromDate.getUTCDate(),
      safeHour,
      0,
      0,
      0
    )
  );

  if (frequency === 'daily') {
    if (candidate.getTime() <= fromDate.getTime()) {
      candidate.setUTCDate(candidate.getUTCDate() + 1);
    }
    return candidate.toISOString();
  }

  // Weekly schedule
  const targetDay =
    dayOfWeek !== null && Number.isInteger(dayOfWeek) && dayOfWeek >= 0 && dayOfWeek <= 6
      ? dayOfWeek
      : 1; // Default Monday UTC
  const currentDay = candidate.getUTCDay();
  let deltaDays = (targetDay - currentDay + 7) % 7;
  if (deltaDays === 0 && candidate.getTime() <= fromDate.getTime()) {
    deltaDays = 7;
  }
  candidate.setUTCDate(candidate.getUTCDate() + deltaDays);
  return candidate.toISOString();
}

function mapScheduleRow(row: Record<string, unknown>): ScanScheduleRecord {
  return {
    id: String(row.id),
    name: String(row.name),
    targetUrl: String(row.target_url),
    scanType: row.scan_type as ScanType,
    frequency: row.frequency === 'weekly' ? 'weekly' : 'daily',
    runHourUtc: Number(row.run_hour_utc ?? 2),
    dayOfWeek: row.day_of_week === null || row.day_of_week === undefined ? null : Number(row.day_of_week),
    allowLocalLab: Number(row.allow_local_lab) === 1,
    authorized: Number(row.authorized) === 1,
    requestTimeoutMs: Number(row.request_timeout_ms ?? 6000),
    followRedirects: Number(row.follow_redirects) === 1,
    enabled: Number(row.enabled) === 1,
    lastRunAt: row.last_run_at === null ? null : String(row.last_run_at),
    lastScanId: row.last_scan_id === null ? null : String(row.last_scan_id),
    nextRunAt: String(row.next_run_at),
    createdAt: String(row.created_at),
  };
}

export function listSchedules(): ScanScheduleRecord[] {
  const rows = db
    .prepare('SELECT * FROM scan_schedules ORDER BY enabled DESC, next_run_at ASC')
    .all() as Record<string, unknown>[];
  return rows.map(mapScheduleRow);
}

export function getScheduleById(id: string): ScanScheduleRecord | null {
  const row = db
    .prepare('SELECT * FROM scan_schedules WHERE id = ?')
    .get(id) as Record<string, unknown> | undefined;
  return row ? mapScheduleRow(row) : null;
}

export async function createSchedule(params: {
  name: string;
  targetUrl: string;
  scanType: ScanType;
  frequency: ScheduleFrequency;
  runHourUtc: number;
  dayOfWeek: number | null;
  allowLocalLab: boolean;
  authorized: boolean;
  requestTimeoutMs: number;
  followRedirects: boolean;
}): Promise<ScanScheduleRecord> {
  // Validate target URL & DNS safety before persisting recurring schedule
  const validated = await validateAndResolveTarget(params.targetUrl, params.allowLocalLab);

  const id = `SCH-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
  const now = new Date();
  const safeHour = Math.min(23, Math.max(0, Math.floor(params.runHourUtc)));
  const safeDay =
    params.frequency === 'weekly'
      ? params.dayOfWeek !== null && params.dayOfWeek >= 0 && params.dayOfWeek <= 6
        ? Math.floor(params.dayOfWeek)
        : 1
      : null;
  const nextRunAt = computeNextRunUtc(params.frequency, safeHour, safeDay, now);

  db.prepare(`
    INSERT INTO scan_schedules (
      id, name, target_url, scan_type, frequency, run_hour_utc, day_of_week,
      allow_local_lab, authorized, request_timeout_ms, follow_redirects,
      enabled, next_run_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
  `).run(
    id,
    params.name.trim(),
    validated.normalizedUrl,
    params.scanType,
    params.frequency,
    safeHour,
    safeDay,
    params.allowLocalLab ? 1 : 0,
    params.authorized ? 1 : 0,
    params.requestTimeoutMs,
    params.followRedirects ? 1 : 0,
    nextRunAt,
    now.toISOString()
  );

  return getScheduleById(id)!;
}

export function updateSchedule(
  id: string,
  patch: { enabled?: boolean; frequency?: ScheduleFrequency; runHourUtc?: number; dayOfWeek?: number | null }
): ScanScheduleRecord | null {
  const existing = getScheduleById(id);
  if (!existing) return null;

  const nextFreq = patch.frequency ?? existing.frequency;
  const nextHour =
    patch.runHourUtc !== undefined
      ? Math.min(23, Math.max(0, Math.floor(patch.runHourUtc)))
      : existing.runHourUtc;
  const nextDay =
    nextFreq === 'weekly'
      ? patch.dayOfWeek !== undefined
        ? patch.dayOfWeek
        : existing.dayOfWeek ?? 1
      : null;
  const nextEnabled = patch.enabled !== undefined ? (patch.enabled ? 1 : 0) : existing.enabled ? 1 : 0;
  const nextRunAt = computeNextRunUtc(nextFreq, nextHour, nextDay, new Date());

  db.prepare(`
    UPDATE scan_schedules
    SET frequency = ?, run_hour_utc = ?, day_of_week = ?, enabled = ?, next_run_at = ?
    WHERE id = ?
  `).run(nextFreq, nextHour, nextDay, nextEnabled, nextRunAt, id);

  return getScheduleById(id);
}

export function deleteSchedule(id: string): boolean {
  const result = db.prepare('DELETE FROM scan_schedules WHERE id = ?').run(id);
  return Number(result.changes) > 0;
}

export async function runScheduleNow(scheduleId: string) {
  const schedule = getScheduleById(scheduleId);
  if (!schedule) {
    throw new Error('Schedule not found.');
  }

  const scan = await initiateScan({
    targetUrl: schedule.targetUrl,
    scanType: schedule.scanType,
    allowLocalLab: schedule.allowLocalLab,
    authorized: schedule.authorized,
    requestTimeoutMs: schedule.requestTimeoutMs,
    followRedirects: schedule.followRedirects,
  });

  const now = new Date();
  const nextRunAt = computeNextRunUtc(
    schedule.frequency,
    schedule.runHourUtc,
    schedule.dayOfWeek,
    now
  );

  db.prepare(`
    UPDATE scan_schedules
    SET last_run_at = ?, last_scan_id = ?, next_run_at = ?
    WHERE id = ?
  `).run(now.toISOString(), scan.id, nextRunAt, schedule.id);

  return { scan, schedule: getScheduleById(schedule.id)! };
}

export async function processDueSchedules(): Promise<number> {
  if (tickInFlight) return 0;
  tickInFlight = true;
  let launched = 0;

  try {
    const nowIso = new Date().toISOString();
    const dueRows = db
      .prepare(
        `SELECT * FROM scan_schedules WHERE enabled = 1 AND next_run_at <= ? ORDER BY next_run_at ASC LIMIT 5`
      )
      .all(nowIso) as Record<string, unknown>[];

    for (const row of dueRows) {
      const schedule = mapScheduleRow(row);
      const nextRunAt = computeNextRunUtc(
        schedule.frequency,
        schedule.runHourUtc,
        schedule.dayOfWeek,
        new Date()
      );
      try {
        await runScheduleNow(schedule.id);
        launched++;
      } catch (err) {
        console.error(`Scheduled scan ${schedule.id} failed to start:`, err);
        db.prepare(`UPDATE scan_schedules SET next_run_at = ? WHERE id = ?`).run(
          nextRunAt,
          schedule.id
        );
      }
    }
  } finally {
    tickInFlight = false;
  }

  return launched;
}

export function startScanScheduler(): void {
  if (schedulerTimer) return;
  schedulerTimer = setInterval(() => {
    void processDueSchedules();
  }, CHECK_INTERVAL_MS);
  // Ensure timer does not prevent clean shutdown
  if (typeof schedulerTimer.unref === 'function') {
    schedulerTimer.unref();
  }
}
