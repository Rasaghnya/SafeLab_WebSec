import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type {
  DashboardStats,
  FindingRecord,
  ModuleCheckItem,
  ScanRecord,
  ScanStatus,
  ScanType,
  Severity,
  StageLogEntry,
} from './types.ts';

const DATA_DIR = path.resolve(process.cwd(), 'data');
fs.mkdirSync(DATA_DIR, { recursive: true });
const DB_PATH = path.join(DATA_DIR, 'safelab.db');

export const db = new DatabaseSync(DB_PATH);

db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;

  CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    target_url TEXT NOT NULL,
    normalized_url TEXT NOT NULL,
    scan_type TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    allow_local_lab INTEGER NOT NULL DEFAULT 0,
    authorized INTEGER NOT NULL DEFAULT 0,
    request_timeout_ms INTEGER NOT NULL DEFAULT 6000,
    follow_redirects INTEGER NOT NULL DEFAULT 1,
    http_status_code INTEGER,
    final_url TEXT,
    redirect_count INTEGER NOT NULL DEFAULT 0,
    server_banner TEXT,
    response_time_ms INTEGER,
    duration_ms INTEGER,
    security_score INTEGER,
    assessment_band TEXT,
    assessment_summary TEXT,
    progress_percent INTEGER NOT NULL DEFAULT 0,
    current_stage TEXT NOT NULL DEFAULT 'Queued',
    stage_log_json TEXT NOT NULL DEFAULT '[]',
    module_checks_json TEXT NOT NULL DEFAULT '[]',
    error_message TEXT,
    total_findings INTEGER NOT NULL DEFAULT 0,
    critical_count INTEGER NOT NULL DEFAULT 0,
    high_count INTEGER NOT NULL DEFAULT 0,
    medium_count INTEGER NOT NULL DEFAULT 0,
    low_count INTEGER NOT NULL DEFAULT 0,
    info_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    completed_at TEXT
  );

  CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL,
    check_key TEXT NOT NULL,
    module TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'issue',
    description TEXT NOT NULL,
    evidence TEXT NOT NULL,
    potential_impact TEXT NOT NULL,
    recommended_remediation TEXT NOT NULL,
    technical_explanation TEXT NOT NULL,
    why_it_matters TEXT NOT NULL,
    secure_config_example TEXT NOT NULL,
    secure_config_lang TEXT NOT NULL DEFAULT 'nginx',
    reference_url TEXT,
    score_deduction INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
  );

  CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at DESC);
  CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id);

  CREATE TABLE IF NOT EXISTS webhooks (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    url TEXT NOT NULL,
    signing_secret TEXT,
    min_severity TEXT NOT NULL DEFAULT 'High',
    enabled INTEGER NOT NULL DEFAULT 1,
    allow_local_lab INTEGER NOT NULL DEFAULT 0,
    last_triggered_at TEXT,
    last_status_code INTEGER,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS webhook_deliveries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    webhook_id TEXT NOT NULL,
    scan_id TEXT,
    event_type TEXT NOT NULL,
    trigger_reason TEXT NOT NULL,
    status TEXT NOT NULL,
    response_status INTEGER,
    duration_ms INTEGER,
    error_message TEXT,
    payload_preview TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (webhook_id) REFERENCES webhooks(id) ON DELETE CASCADE,
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE SET NULL
  );

  CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_created_at ON webhook_deliveries(created_at DESC);
  CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_webhook_id ON webhook_deliveries(webhook_id);

  CREATE TABLE IF NOT EXISTS scan_schedules (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    target_url TEXT NOT NULL,
    scan_type TEXT NOT NULL,
    frequency TEXT NOT NULL,
    run_hour_utc INTEGER NOT NULL DEFAULT 2,
    day_of_week INTEGER,
    allow_local_lab INTEGER NOT NULL DEFAULT 0,
    authorized INTEGER NOT NULL DEFAULT 1,
    request_timeout_ms INTEGER NOT NULL DEFAULT 6000,
    follow_redirects INTEGER NOT NULL DEFAULT 1,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_run_at TEXT,
    last_scan_id TEXT,
    next_run_at TEXT NOT NULL,
    created_at TEXT NOT NULL
  );

  CREATE INDEX IF NOT EXISTS idx_scan_schedules_next_run ON scan_schedules(enabled, next_run_at);
`);

function safeParseJson<T>(raw: unknown, fallback: T): T {
  if (typeof raw !== 'string') return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function mapScanRow(row: Record<string, unknown>): ScanRecord {
  return {
    id: String(row.id),
    targetUrl: String(row.target_url),
    normalizedUrl: String(row.normalized_url),
    scanType: row.scan_type as ScanType,
    status: row.status as ScanStatus,
    allowLocalLab: Number(row.allow_local_lab) === 1,
    authorized: Number(row.authorized) === 1,
    requestTimeoutMs: Number(row.request_timeout_ms),
    followRedirects: Number(row.follow_redirects) === 1,
    httpStatusCode: row.http_status_code === null ? null : Number(row.http_status_code),
    finalUrl: row.final_url === null ? null : String(row.final_url),
    redirectCount: Number(row.redirect_count ?? 0),
    serverBanner: row.server_banner === null ? null : String(row.server_banner),
    responseTimeMs: row.response_time_ms === null ? null : Number(row.response_time_ms),
    durationMs: row.duration_ms === null ? null : Number(row.duration_ms),
    securityScore: row.security_score === null ? null : Number(row.security_score),
    assessmentBand: row.assessment_band === null ? null : String(row.assessment_band),
    assessmentSummary: row.assessment_summary === null ? null : String(row.assessment_summary),
    progressPercent: Number(row.progress_percent ?? 0),
    currentStage: String(row.current_stage ?? 'Queued'),
    stageLog: safeParseJson<StageLogEntry[]>(row.stage_log_json, []),
    moduleChecks: safeParseJson<ModuleCheckItem[]>(row.module_checks_json, []),
    errorMessage: row.error_message === null ? null : String(row.error_message),
    totalFindings: Number(row.total_findings ?? 0),
    criticalCount: Number(row.critical_count ?? 0),
    highCount: Number(row.high_count ?? 0),
    mediumCount: Number(row.medium_count ?? 0),
    lowCount: Number(row.low_count ?? 0),
    infoCount: Number(row.info_count ?? 0),
    createdAt: String(row.created_at),
    completedAt: row.completed_at === null ? null : String(row.completed_at),
  };
}

function mapFindingRow(row: Record<string, unknown>): FindingRecord {
  return {
    id: Number(row.id),
    scanId: String(row.scan_id),
    checkKey: String(row.check_key),
    module: String(row.module),
    title: String(row.title),
    severity: row.severity as Severity,
    status: row.status as 'issue' | 'pass',
    description: String(row.description),
    evidence: String(row.evidence),
    potentialImpact: String(row.potential_impact),
    recommendedRemediation: String(row.recommended_remediation),
    technicalExplanation: String(row.technical_explanation),
    whyItMatters: String(row.why_it_matters),
    secureConfigExample: String(row.secure_config_example),
    secureConfigLang: String(row.secure_config_lang),
    referenceUrl: row.reference_url === null ? undefined : String(row.reference_url),
    scoreDeduction: Number(row.score_deduction ?? 0),
    createdAt: String(row.created_at),
  };
}

const insertScanStmt = db.prepare(`
  INSERT INTO scans (
    id, target_url, normalized_url, scan_type, status,
    allow_local_lab, authorized, request_timeout_ms, follow_redirects,
    progress_percent, current_stage, stage_log_json, created_at
  ) VALUES (?, ?, ?, ?, 'running', ?, ?, ?, ?, 5, 'Validating target and resolving DNS', ?, ?)
`);

export function createScanRecord(params: {
  id: string;
  targetUrl: string;
  normalizedUrl: string;
  scanType: ScanType;
  allowLocalLab: boolean;
  authorized: boolean;
  requestTimeoutMs: number;
  followRedirects: boolean;
  stageLog: StageLogEntry[];
}): ScanRecord {
  const now = new Date().toISOString();
  insertScanStmt.run(
    params.id,
    params.targetUrl,
    params.normalizedUrl,
    params.scanType,
    params.allowLocalLab ? 1 : 0,
    params.authorized ? 1 : 0,
    params.requestTimeoutMs,
    params.followRedirects ? 1 : 0,
    JSON.stringify(params.stageLog),
    now
  );
  return getScanById(params.id)!;
}

const updateProgressStmt = db.prepare(`
  UPDATE scans
  SET progress_percent = ?, current_stage = ?, stage_log_json = ?
  WHERE id = ?
`);

export function updateScanProgress(
  scanId: string,
  progressPercent: number,
  currentStage: string,
  stageLog: StageLogEntry[]
): void {
  updateProgressStmt.run(
    Math.min(99, Math.max(0, Math.round(progressPercent))),
    currentStage,
    JSON.stringify(stageLog),
    scanId
  );
}

const updateScanCompletedStmt = db.prepare(`
  UPDATE scans
  SET
    status = 'completed',
    http_status_code = ?,
    final_url = ?,
    redirect_count = ?,
    server_banner = ?,
    response_time_ms = ?,
    duration_ms = ?,
    security_score = ?,
    assessment_band = ?,
    assessment_summary = ?,
    progress_percent = 100,
    current_stage = 'Assessment complete',
    stage_log_json = ?,
    module_checks_json = ?,
    total_findings = ?,
    critical_count = ?,
    high_count = ?,
    medium_count = ?,
    low_count = ?,
    info_count = ?,
    completed_at = ?
  WHERE id = ?
`);

const insertFindingStmt = db.prepare(`
  INSERT INTO findings (
    scan_id, check_key, module, title, severity, status,
    description, evidence, potential_impact, recommended_remediation,
    technical_explanation, why_it_matters, secure_config_example,
    secure_config_lang, reference_url, score_deduction, created_at
  ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`);

export interface FinalizedFindingInsert {
  checkKey: string;
  module: string;
  title: string;
  severity: Severity;
  status: 'issue' | 'pass';
  description: string;
  evidence: string;
  potentialImpact: string;
  recommendedRemediation: string;
  technicalExplanation: string;
  whyItMatters: string;
  secureConfigExample: string;
  secureConfigLang: string;
  referenceUrl?: string;
  scoreDeduction: number;
}

export function completeScanRecord(params: {
  scanId: string;
  httpStatusCode: number | null;
  finalUrl: string | null;
  redirectCount: number;
  serverBanner: string | null;
  responseTimeMs: number | null;
  durationMs: number;
  securityScore: number;
  assessmentBand: string;
  assessmentSummary: string;
  stageLog: StageLogEntry[];
  moduleChecks: ModuleCheckItem[];
  findings: FinalizedFindingInsert[];
}): void {
  const now = new Date().toISOString();
  let criticalCount = 0;
  let highCount = 0;
  let mediumCount = 0;
  let lowCount = 0;
  let infoCount = 0;

  db.exec('BEGIN');
  try {
    for (const finding of params.findings) {
      if (finding.status === 'issue') {
        if (finding.severity === 'Critical') criticalCount++;
        else if (finding.severity === 'High') highCount++;
        else if (finding.severity === 'Medium') mediumCount++;
        else if (finding.severity === 'Low') lowCount++;
        else infoCount++;
      }
      insertFindingStmt.run(
        params.scanId,
        finding.checkKey,
        finding.module,
        finding.title,
        finding.severity,
        finding.status,
        finding.description,
        finding.evidence,
        finding.potentialImpact,
        finding.recommendedRemediation,
        finding.technicalExplanation,
        finding.whyItMatters,
        finding.secureConfigExample,
        finding.secureConfigLang,
        finding.referenceUrl ?? null,
        finding.scoreDeduction,
        now
      );
    }

    const totalFindings = criticalCount + highCount + mediumCount + lowCount + infoCount;

    updateScanCompletedStmt.run(
      params.httpStatusCode,
      params.finalUrl,
      params.redirectCount,
      params.serverBanner,
      params.responseTimeMs,
      params.durationMs,
      params.securityScore,
      params.assessmentBand,
      params.assessmentSummary,
      JSON.stringify(params.stageLog),
      JSON.stringify(params.moduleChecks),
      totalFindings,
      criticalCount,
      highCount,
      mediumCount,
      lowCount,
      infoCount,
      now,
      params.scanId
    );
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
}

const failScanStmt = db.prepare(`
  UPDATE scans
  SET
    status = 'failed',
    error_message = ?,
    duration_ms = ?,
    progress_percent = 100,
    current_stage = 'Scan stopped with error',
    stage_log_json = ?,
    completed_at = ?
  WHERE id = ?
`);

export function failScanRecord(
  scanId: string,
  errorMessage: string,
  durationMs: number,
  stageLog: StageLogEntry[]
): void {
  failScanStmt.run(
    errorMessage,
    durationMs,
    JSON.stringify(stageLog),
    new Date().toISOString(),
    scanId
  );
}

const getScanStmt = db.prepare('SELECT * FROM scans WHERE id = ?');
export function getScanById(scanId: string): ScanRecord | null {
  const row = getScanStmt.get(scanId) as Record<string, unknown> | undefined;
  return row ? mapScanRow(row) : null;
}

const getFindingsByScanStmt = db.prepare(`
  SELECT * FROM findings
  WHERE scan_id = ?
  ORDER BY
    CASE status WHEN 'issue' THEN 0 ELSE 1 END,
    CASE severity
      WHEN 'Critical' THEN 0
      WHEN 'High' THEN 1
      WHEN 'Medium' THEN 2
      WHEN 'Low' THEN 3
      ELSE 4
    END,
    id ASC
`);
export function getFindingsForScan(scanId: string): FindingRecord[] {
  const rows = getFindingsByScanStmt.all(scanId) as Record<string, unknown>[];
  return rows.map(mapFindingRow);
}

const getFindingByIdStmt = db.prepare('SELECT * FROM findings WHERE scan_id = ? AND id = ?');
export function getFindingById(scanId: string, findingId: number): FindingRecord | null {
  const row = getFindingByIdStmt.get(scanId, findingId) as Record<string, unknown> | undefined;
  return row ? mapFindingRow(row) : null;
}

export function listScans(options?: { search?: string; status?: string; limit?: number }): ScanRecord[] {
  const clauses: string[] = [];
  const params: (string | number)[] = [];

  if (options?.search && options.search.trim().length > 0) {
    clauses.push('(target_url LIKE ? OR id LIKE ? OR scan_type LIKE ?)');
    const like = `%${options.search.trim()}%`;
    params.push(like, like, like);
  }

  if (options?.status && ['completed', 'failed', 'running', 'pending'].includes(options.status)) {
    clauses.push('status = ?');
    params.push(options.status);
  }

  const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
  const limit = Math.min(200, Math.max(1, options?.limit ?? 100));
  params.push(limit);

  const stmt = db.prepare(`SELECT * FROM scans ${where} ORDER BY created_at DESC LIMIT ?`);
  const rows = stmt.all(...params) as Record<string, unknown>[];
  return rows.map(mapScanRow);
}

const deleteScanStmt = db.prepare('DELETE FROM scans WHERE id = ?');
export function deleteScanById(scanId: string): boolean {
  const result = deleteScanStmt.run(scanId);
  return Number(result.changes) > 0;
}

export function getDashboardStats(): DashboardStats {
  const summaryRow = db.prepare(`
    SELECT
      COUNT(*) AS total_scans,
      SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) AS successful_scans,
      SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) AS failed_scans,
      SUM(CASE WHEN status IN ('running', 'pending') THEN 1 ELSE 0 END) AS running_scans,
      COALESCE(SUM(CASE WHEN status = 'completed' THEN total_findings ELSE 0 END), 0) AS total_findings,
      COALESCE(SUM(CASE WHEN status = 'completed' THEN critical_count ELSE 0 END), 0) AS critical_count,
      COALESCE(SUM(CASE WHEN status = 'completed' THEN high_count ELSE 0 END), 0) AS high_count,
      COALESCE(SUM(CASE WHEN status = 'completed' THEN medium_count ELSE 0 END), 0) AS medium_count,
      COALESCE(SUM(CASE WHEN status = 'completed' THEN low_count ELSE 0 END), 0) AS low_count,
      COALESCE(SUM(CASE WHEN status = 'completed' THEN info_count ELSE 0 END), 0) AS info_count,
      AVG(CASE WHEN status = 'completed' THEN security_score ELSE NULL END) AS avg_score
    FROM scans
  `).get() as Record<string, unknown>;

  const recentScans = listScans({ limit: 6 });
  const latestCompleted = db.prepare(
    `SELECT * FROM scans WHERE status = 'completed' ORDER BY completed_at DESC LIMIT 1`
  ).get() as Record<string, unknown> | undefined;

  const trendRows = db.prepare(`
    SELECT id, target_url, security_score, critical_count, high_count, medium_count, low_count, total_findings, completed_at
    FROM scans
    WHERE status = 'completed' AND security_score IS NOT NULL
    ORDER BY completed_at DESC
    LIMIT 14
  `).all() as Record<string, unknown>[];

  const trendSeries = trendRows.reverse().map((r) => {
    const rawDate = String(r.completed_at ?? '');
    const d = new Date(rawDate);
    const dateLabel = Number.isNaN(d.getTime())
      ? rawDate.slice(5, 10)
      : d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
    let targetHost = String(r.target_url ?? '');
    try {
      targetHost = new URL(targetHost).hostname;
    } catch {
      // Keep original string if malformed
    }
    return {
      scanId: String(r.id),
      dateLabel,
      targetHost,
      score: Number(r.security_score ?? 0),
      highRiskCount: Number(r.critical_count ?? 0) + Number(r.high_count ?? 0),
      mediumLowCount: Number(r.medium_count ?? 0) + Number(r.low_count ?? 0),
      totalFindings: Number(r.total_findings ?? 0),
    };
  });

  return {
    totalScans: Number(summaryRow.total_scans ?? 0),
    successfulScans: Number(summaryRow.successful_scans ?? 0),
    failedScans: Number(summaryRow.failed_scans ?? 0),
    runningScans: Number(summaryRow.running_scans ?? 0),
    totalFindings: Number(summaryRow.total_findings ?? 0),
    averageScore:
      summaryRow.avg_score === null || summaryRow.avg_score === undefined
        ? null
        : Math.round(Number(summaryRow.avg_score)),
    severityDistribution: [
      { severity: 'Critical', count: Number(summaryRow.critical_count ?? 0) },
      { severity: 'High', count: Number(summaryRow.high_count ?? 0) },
      { severity: 'Medium', count: Number(summaryRow.medium_count ?? 0) },
      { severity: 'Low', count: Number(summaryRow.low_count ?? 0) },
      { severity: 'Informational', count: Number(summaryRow.info_count ?? 0) },
    ],
    trendSeries,
    recentScans,
    latestScan: latestCompleted ? mapScanRow(latestCompleted) : null,
  };
}
