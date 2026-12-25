import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  AlertCircle,
  CalendarClock,
  CheckCircle2,
  Lock,
  Play,
  Plus,
  Trash2,
} from 'lucide-react';
import { formatUserFacingError } from '../lib/firebase.ts';
import { api } from '../services/api.ts';
import { firestoreService } from '../services/firestoreService.ts';
import {
  formatDateTime,
  SCAN_TYPE_LABELS,
  SCAN_TYPE_OPTIONS,
  type ScanScheduleRecord,
  type ScanType,
  type ScheduleFrequency,
} from '../types.ts';
import { ConfirmDialog } from '../components/ConfirmDialog.tsx';

const WEEKDAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];

export function Schedules() {
  const navigate = useNavigate();
  const [schedules, setSchedules] = useState<ScanScheduleRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Create form
  const [name, setName] = useState('');
  const [targetUrl, setTargetUrl] = useState('');
  const [scanType, setScanType] = useState<ScanType>('complete');
  const [frequency, setFrequency] = useState<ScheduleFrequency>('weekly');
  const [runHourUtc, setRunHourUtc] = useState(2);
  const [dayOfWeek, setDayOfWeek] = useState(1);
  const [allowLocalLab, setAllowLocalLab] = useState(false);
  const [authorized, setAuthorized] = useState(false);
  const [saving, setSaving] = useState(false);

  // Actions
  const [runningId, setRunningId] = useState<string | null>(null);
  const [pendingDelete, setPendingDelete] = useState<ScanScheduleRecord | null>(null);
  const [deleting, setDeleting] = useState(false);

  const loadSchedules = useCallback(async () => {
    try {
      const list = await firestoreService.listSchedules();
      setSchedules(list);
      setError(null);
    } catch (err) {
      setError(formatUserFacingError(err, 'Unable to load scheduled scans.'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadSchedules();
  }, [loadSchedules]);

  const dueSchedules = useMemo(() => {
    const nowMs = Date.now();
    return schedules.filter((sch) => sch.enabled && Date.parse(sch.nextRunAt) <= nowMs);
  }, [schedules]);

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);

    if (!authorized) {
      setError('You must confirm explicit authorization for recurring scans.');
      return;
    }

    setSaving(true);
    try {
      const validated = await api.validateTarget(targetUrl.trim(), allowLocalLab);
      await firestoreService.createSchedule({
        name: name.trim(),
        targetUrl: validated.normalizedUrl,
        scanType,
        frequency,
        runHourUtc,
        dayOfWeek: frequency === 'weekly' ? dayOfWeek : null,
        authorized,
        allowLocalLab,
        requestTimeoutMs: 6000,
        followRedirects: true,
      });
      setName('');
      setTargetUrl('');
      setAuthorized(false);
      setAllowLocalLab(false);
      setNotice(
        'Recurring scan schedule saved to Cloud Firestore. Due runs are highlighted here so you can launch them with one click while signed in.'
      );
      await loadSchedules();
    } catch (err) {
      setError(formatUserFacingError(err, 'Failed to create schedule.'));
    } finally {
      setSaving(false);
    }
  };

  const handleToggleEnabled = async (schedule: ScanScheduleRecord) => {
    setError(null);
    try {
      await firestoreService.toggleSchedule(schedule);
      await loadSchedules();
    } catch (err) {
      setError(formatUserFacingError(err, 'Failed to update schedule.'));
    }
  };

  const handleRunNow = async (schedule: ScanScheduleRecord) => {
    setError(null);
    setNotice(null);
    setRunningId(schedule.id);
    try {
      const { result } = await api.runScan({
        targetUrl: schedule.targetUrl,
        scanType: schedule.scanType,
        authorized: schedule.authorized,
        allowLocalLab: schedule.allowLocalLab,
        requestTimeoutMs: schedule.requestTimeoutMs,
        followRedirects: schedule.followRedirects,
      });

      const savedScan = await firestoreService.saveScanResult(result);
      await firestoreService.markScheduleExecuted(schedule, savedScan.id);

      if (savedScan.status === 'completed' && (savedScan.criticalCount > 0 || savedScan.highCount > 0)) {
        try {
          const hooks = await firestoreService.listWebhooks();
          const { outcomes } = await api.dispatchScanWebhooks(hooks, savedScan, result.findings);
          for (const outcome of outcomes) {
            await firestoreService.recordWebhookDelivery({
              ...outcome,
              scanId: savedScan.id,
            });
          }
        } catch (whErr) {
          console.error('Webhook notification warning:', whErr);
        }
      }

      navigate(`/scans/${savedScan.id}`);
    } catch (err) {
      setError(formatUserFacingError(err, 'Failed to run scheduled scan.'));
      setRunningId(null);
    }
  };

  const confirmDelete = async () => {
    if (!pendingDelete) return;
    setDeleting(true);
    try {
      await firestoreService.deleteSchedule(pendingDelete.id);
      setPendingDelete(null);
      await loadSchedules();
    } catch (err) {
      setError(formatUserFacingError(err, 'Failed to delete schedule.'));
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-100">
          Scheduled Security Scans
        </h1>
        <p className="mt-1 text-sm text-slate-400 max-w-3xl">
          Define daily or weekly posture checks for authorized targets stored privately in Cloud Firestore. Because SafeLab verifies your Google session for every scan, due schedules surface here for one-click execution and feed directly into Dashboard trend analytics and Critical/High webhook alerts.
        </p>
      </div>

      {dueSchedules.length > 0 && (
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-md border border-sky-500/35 bg-sky-500/10 p-4 text-sm text-sky-200">
          <div className="flex items-start gap-2.5">
            <CalendarClock className="w-4 h-4 mt-0.5 shrink-0 text-sky-400" aria-hidden="true" />
            <span>
              {dueSchedules.length} scheduled {dueSchedules.length === 1 ? 'scan is' : 'scans are'} due for execution.
            </span>
          </div>
          <button
            type="button"
            disabled={runningId !== null}
            onClick={() => void handleRunNow(dueSchedules[0])}
            className="inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-sky-600 hover:bg-sky-500 rounded-md cursor-pointer disabled:opacity-60 whitespace-nowrap"
          >
            <Play className="w-3.5 h-3.5" aria-hidden="true" />
            Run Next Due
          </button>
        </div>
      )}

      {error && (
        <div role="alert" className="flex items-start gap-2.5 rounded-md border border-red-500/35 bg-red-500/10 p-4 text-sm text-red-300">
          <AlertCircle className="w-4 h-4 mt-0.5 shrink-0" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      {notice && (
        <div className="flex items-start gap-2.5 rounded-md border border-emerald-500/35 bg-emerald-500/10 p-4 text-sm text-emerald-300">
          <CheckCircle2 className="w-4 h-4 mt-0.5 shrink-0" aria-hidden="true" />
          <span>{notice}</span>
        </div>
      )}

      {/* Create Schedule Form */}
      <form onSubmit={handleCreate} className="rounded-lg border border-[#1f2a3e] bg-[#111827] p-6 space-y-5">
        <div className="flex items-center gap-2 text-slate-100">
          <Plus className="w-4 h-4 text-sky-400" aria-hidden="true" />
          <h2 className="text-base font-semibold">Create Recurring Schedule</h2>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label htmlFor="sch-name" className="block text-xs font-medium text-slate-300">
              Schedule Name
            </label>
            <input
              id="sch-name"
              type="text"
              required
              maxLength={80}
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Weekly Production Header Check"
              className="mt-1.5 w-full rounded-md border border-[#2a3852] bg-[#0b1120] px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
          </div>

          <div>
            <label htmlFor="sch-type" className="block text-xs font-medium text-slate-300">
              Scan Profile
            </label>
            <select
              id="sch-type"
              value={scanType}
              onChange={(e) => setScanType(e.target.value as ScanType)}
              className="mt-1.5 w-full rounded-md border border-[#2a3852] bg-[#0b1120] px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
            >
              {SCAN_TYPE_OPTIONS.map((opt) => (
                <option key={opt.id} value={opt.id}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>

          <div className="md:col-span-2">
            <label htmlFor="sch-url" className="block text-xs font-medium text-slate-300">
              Target URL
            </label>
            <input
              id="sch-url"
              type="url"
              required
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              placeholder="https://example.com"
              className="mt-1.5 w-full rounded-md border border-[#2a3852] bg-[#0b1120] px-3 py-2 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
          </div>

          <div>
            <label htmlFor="sch-freq" className="block text-xs font-medium text-slate-300">
              Frequency
            </label>
            <select
              id="sch-freq"
              value={frequency}
              onChange={(e) => setFrequency(e.target.value as ScheduleFrequency)}
              className="mt-1.5 w-full rounded-md border border-[#2a3852] bg-[#0b1120] px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
            >
              <option value="daily">Daily</option>
              <option value="weekly">Weekly</option>
            </select>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label htmlFor="sch-hour" className="block text-xs font-medium text-slate-300">
                Run Hour (UTC)
              </label>
              <select
                id="sch-hour"
                value={runHourUtc}
                onChange={(e) => setRunHourUtc(Number(e.target.value))}
                className="mt-1.5 w-full rounded-md border border-[#2a3852] bg-[#0b1120] px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none tabular-nums"
              >
                {Array.from({ length: 24 }, (_, h) => (
                  <option key={h} value={h}>
                    {String(h).padStart(2, '0')}:00 UTC
                  </option>
                ))}
              </select>
            </div>

            {frequency === 'weekly' && (
              <div>
                <label htmlFor="sch-day" className="block text-xs font-medium text-slate-300">
                  Day of Week
                </label>
                <select
                  id="sch-day"
                  value={dayOfWeek}
                  onChange={(e) => setDayOfWeek(Number(e.target.value))}
                  className="mt-1.5 w-full rounded-md border border-[#2a3852] bg-[#0b1120] px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
                >
                  {WEEKDAYS.map((day, idx) => (
                    <option key={day} value={idx}>
                      {day}
                    </option>
                  ))}
                </select>
              </div>
            )}
          </div>
        </div>

        <div className="space-y-3 pt-3 border-t border-[#1f2a3e]">
          <label className="flex items-start gap-2.5 text-xs text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={allowLocalLab}
              onChange={(e) => setAllowLocalLab(e.target.checked)}
              className="mt-0.5 h-4 w-4 accent-sky-500 rounded"
            />
            <span>Allow loopback target (<span className="font-mono">localhost</span>) for local lab testing</span>
          </label>

          <label className="flex items-start gap-2.5 text-xs text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={authorized}
              onChange={(e) => setAuthorized(e.target.checked)}
              className="mt-0.5 h-4 w-4 accent-sky-500 rounded"
            />
            <span className="flex items-center gap-1.5">
              <Lock className="w-3.5 h-3.5 text-sky-400 shrink-0" aria-hidden="true" />
              I confirm ongoing authorization to run recurring non-invasive scans on this target.
            </span>
          </label>
        </div>

        <div className="flex justify-end">
          <button
            type="submit"
            disabled={saving}
            className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-sky-600 hover:bg-sky-500 rounded-md transition-colors cursor-pointer disabled:opacity-60 whitespace-nowrap"
          >
            <CalendarClock className="w-4 h-4" aria-hidden="true" />
            {saving ? 'Validating & Saving...' : 'Save Schedule'}
          </button>
        </div>
      </form>

      {/* Active Schedules Table */}
      <section className="rounded-lg border border-[#1f2a3e] bg-[#111827] overflow-hidden">
        <div className="px-6 py-4 border-b border-[#1f2a3e] flex items-center justify-between">
          <h2 className="text-base font-semibold text-slate-100">Configured Schedules</h2>
          <span className="font-mono text-xs text-slate-400 tabular-nums">{schedules.length} total</span>
        </div>

        {loading ? (
          <div className="p-6">
            <div className="h-14 bg-[#162033] rounded animate-pulse" />
          </div>
        ) : schedules.length === 0 ? (
          <div className="px-6 py-10 text-center space-y-2">
            <CalendarClock className="w-7 h-7 text-slate-500 mx-auto" aria-hidden="true" />
            <p className="text-sm font-medium text-slate-200">No recurring schedules configured</p>
            <p className="text-xs text-slate-400">
              Schedule a daily or weekly assessment above to track posture trends over time.
            </p>
          </div>
        ) : (
          <div className="divide-y divide-[#1f2a3e]">
            {schedules.map((sch) => {
              const isDue = sch.enabled && Date.parse(sch.nextRunAt) <= Date.now();
              return (
                <div
                  key={sch.id}
                  className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 px-6 py-4"
                >
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                      <span className="text-sm font-medium text-slate-100">{sch.name}</span>
                      <span className="text-slate-600" aria-hidden="true">·</span>
                      <span className="text-xs text-slate-300 capitalize">
                        {sch.frequency === 'weekly' && sch.dayOfWeek !== null
                          ? `Weekly (${WEEKDAYS[sch.dayOfWeek]} ${String(sch.runHourUtc).padStart(2, '0')}:00 UTC)`
                          : `Daily (${String(sch.runHourUtc).padStart(2, '0')}:00 UTC)`}
                      </span>
                      <span className="text-slate-600" aria-hidden="true">·</span>
                      <span className={`text-xs ${sch.enabled ? (isDue ? 'text-sky-400' : 'text-emerald-400') : 'text-slate-500'}`}>
                        {sch.enabled ? (isDue ? 'Due now' : 'Active') : 'Paused'}
                      </span>
                    </div>
                    <p className="font-mono text-xs text-slate-400 break-all">
                      {sch.targetUrl} · {SCAN_TYPE_LABELS[sch.scanType] ?? sch.scanType}
                    </p>
                    <p className="text-[11px] text-slate-500 tabular-nums">
                      Next run: {formatDateTime(sch.nextRunAt)}
                      {sch.lastRunAt && (
                        <>
                          {' · '}Last run: {formatDateTime(sch.lastRunAt)}
                        </>
                      )}
                      {sch.lastScanId && (
                        <>
                          {' · '}
                          <Link to={`/scans/${sch.lastScanId}`} className="font-mono text-sky-400 hover:underline">
                            {sch.lastScanId}
                          </Link>
                        </>
                      )}
                    </p>
                  </div>

                  <div className="flex flex-wrap items-center gap-2 shrink-0">
                    <button
                      type="button"
                      disabled={runningId !== null}
                      onClick={() => void handleRunNow(sch)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-sky-300 border border-sky-500/35 hover:bg-sky-500/10 rounded-md cursor-pointer disabled:opacity-60 whitespace-nowrap"
                    >
                      <Play className="w-3.5 h-3.5" aria-hidden="true" />
                      {runningId === sch.id ? 'Scanning...' : 'Run Now'}
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleToggleEnabled(sch)}
                      className="px-3 py-1.5 text-xs font-medium text-slate-300 border border-[#2a3852] hover:bg-[#162033] rounded-md cursor-pointer whitespace-nowrap"
                    >
                      {sch.enabled ? 'Pause' : 'Enable'}
                    </button>
                    <button
                      type="button"
                      onClick={() => setPendingDelete(sch)}
                      className="p-1.5 text-slate-400 hover:text-red-400 cursor-pointer"
                      aria-label={`Delete schedule ${sch.name}`}
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>

      <ConfirmDialog
        open={pendingDelete !== null}
        title="Delete recurring schedule?"
        description={
          pendingDelete
            ? `Remove "${pendingDelete.name}" (${pendingDelete.targetUrl})? Existing completed scans remain in Scan History.`
            : ''
        }
        confirmLabel="Delete Schedule"
        destructive
        busy={deleting}
        onConfirm={confirmDelete}
        onCancel={() => setPendingDelete(null)}
      />
    </div>
  );
}
