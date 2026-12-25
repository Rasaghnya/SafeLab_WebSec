import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import {
  AlertCircle,
  ArrowLeft,
  CheckCircle2,
  ChevronRight,
  Clock,
  Download,
  Loader2,
  RotateCw,
  Search,
  Trash2,
  XCircle,
} from 'lucide-react';
import { api } from '../services/api.ts';
import {
  formatDateTime,
  formatDuration,
  SCAN_TYPE_LABELS,
  type FindingRecord,
  type ScanRecord,
  type Severity,
} from '../types.ts';
import { scoreColorClass, SeverityLabel } from '../components/SeverityLabel.tsx';
import { ConfirmDialog } from '../components/ConfirmDialog.tsx';

type SeverityFilter = 'all' | Severity | 'passed';

export function ScanResults() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();

  const [scan, setScan] = useState<ScanRecord | null>(null);
  const [findings, setFindings] = useState<FindingRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState<SeverityFilter>('all');
  const [search, setSearch] = useState('');
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const fetchScan = useCallback(async () => {
    if (!id) return;
    try {
      const data = await api.getScan(id);
      setScan(data.scan);
      setFindings(data.findings);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load scan results.');
    } finally {
      setLoading(false);
    }
  }, [id]);

  useEffect(() => {
    setLoading(true);
    void fetchScan();
  }, [fetchScan]);

  // Poll cleanly while scan is running
  useEffect(() => {
    if (!scan || (scan.status !== 'running' && scan.status !== 'pending')) return;
    const timer = window.setInterval(() => {
      void fetchScan();
    }, 650);
    return () => window.clearInterval(timer);
  }, [scan, fetchScan]);

  const handleDelete = async () => {
    if (!scan) return;
    setDeleting(true);
    try {
      await api.deleteScan(scan.id);
      navigate('/history');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete scan.');
      setDeleting(false);
      setDeleteOpen(false);
    }
  };

  const filteredFindings = useMemo(() => {
    const query = search.trim().toLowerCase();
    return findings.filter((f) => {
      if (filter === 'passed' && f.status !== 'pass') return false;
      if (filter === 'all' && f.status !== 'issue') return false;
      if (
        filter !== 'all' &&
        filter !== 'passed' &&
        (f.status !== 'issue' || f.severity !== filter)
      ) {
        return false;
      }
      if (!query) return true;
      return (
        f.title.toLowerCase().includes(query) ||
        f.module.toLowerCase().includes(query) ||
        f.description.toLowerCase().includes(query) ||
        f.evidence.toLowerCase().includes(query)
      );
    });
  }, [findings, filter, search]);

  const passedCount = useMemo(() => findings.filter((f) => f.status === 'pass').length, [findings]);

  if (loading) {
    return (
      <div className="space-y-6">
        <div className="h-7 w-40 bg-[#111827] rounded animate-pulse" />
        <div className="h-44 rounded-lg border border-[#1f2a3e] bg-[#111827] animate-pulse" />
        <div className="h-72 rounded-lg border border-[#1f2a3e] bg-[#111827] animate-pulse" />
      </div>
    );
  }

  if (error || !scan) {
    return (
      <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-6">
        <h1 className="text-lg font-semibold text-red-300">Scan not available</h1>
        <p className="mt-1 text-sm text-red-200/80">{error ?? 'Scan record was not found.'}</p>
        <Link
          to="/history"
          className="mt-4 inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-sky-600 hover:bg-sky-500 rounded-md"
        >
          <ArrowLeft className="w-4 h-4" />
          Back to Scan History
        </Link>
      </div>
    );
  }

  const isRunning = scan.status === 'running' || scan.status === 'pending';

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-start justify-between gap-4">
        <div className="min-w-0">
          <Link
            to="/history"
            className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 hover:text-slate-200"
          >
            <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
            Scan History
          </Link>
          <h1 className="mt-2 font-mono text-xl sm:text-2xl font-semibold text-slate-100 break-all">
            {scan.targetUrl}
          </h1>
          <div className="mt-2 flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs text-slate-400 tabular-nums">
            <span className="font-mono text-slate-300">{scan.id}</span>
            <span aria-hidden="true">·</span>
            <span>{SCAN_TYPE_LABELS[scan.scanType] ?? scan.scanType}</span>
            <span aria-hidden="true">·</span>
            <span>{formatDateTime(scan.createdAt)}</span>
            {scan.allowLocalLab && (
              <>
                <span aria-hidden="true">·</span>
                <span className="text-sky-400">Local Lab Mode</span>
              </>
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          {scan.status === 'completed' && (
            <a
              href={api.getPdfDownloadUrl(scan.id)}
              className="inline-flex items-center gap-2 px-3.5 py-2 text-sm font-medium text-white bg-sky-600 hover:bg-sky-500 rounded-md transition-colors whitespace-nowrap"
            >
              <Download className="w-4 h-4" aria-hidden="true" />
              Download PDF
            </a>
          )}
          <Link
            to={`/scan/new?target=${encodeURIComponent(scan.targetUrl)}`}
            className="inline-flex items-center gap-2 px-3.5 py-2 text-sm font-medium text-slate-200 border border-[#1f2a3e] hover:bg-[#162033] rounded-md transition-colors whitespace-nowrap"
          >
            <RotateCw className="w-4 h-4" aria-hidden="true" />
            Re-scan
          </Link>
          <button
            type="button"
            onClick={() => setDeleteOpen(true)}
            className="inline-flex items-center gap-2 px-3.5 py-2 text-sm font-medium text-red-400 border border-[#1f2a3e] hover:border-red-500/40 hover:bg-red-500/10 rounded-md transition-colors cursor-pointer whitespace-nowrap"
          >
            <Trash2 className="w-4 h-4" aria-hidden="true" />
            Delete
          </button>
        </div>
      </div>

      {/* Live Progress View */}
      {isRunning && (
        <section className="rounded-lg border border-[#1f2a3e] bg-[#111827] p-6 space-y-5">
          <div className="flex items-center justify-between gap-4">
            <div className="flex items-center gap-2.5">
              <Loader2 className="w-4 h-4 text-sky-400 animate-spin" aria-hidden="true" />
              <h2 className="text-base font-semibold text-slate-100">{scan.currentStage}</h2>
            </div>
            <span className="font-mono text-sm font-semibold text-sky-400 tabular-nums">
              {scan.progressPercent}%
            </span>
          </div>

          <div className="h-2 w-full rounded-full bg-[#1f2a3e] overflow-hidden">
            <div
              className="h-full bg-sky-500 transition-all duration-300"
              style={{ width: `${Math.max(4, scan.progressPercent)}%` }}
            />
          </div>

          <ul className="divide-y divide-[#1f2a3e] text-sm">
            {scan.stageLog.map((stage) => (
              <li key={stage.module} className="flex items-start justify-between gap-4 py-3">
                <div className="flex items-start gap-2.5 min-w-0">
                  {stage.status === 'done' ? (
                    <CheckCircle2 className="w-4 h-4 text-emerald-400 mt-0.5 shrink-0" />
                  ) : stage.status === 'running' ? (
                    <Loader2 className="w-4 h-4 text-sky-400 mt-0.5 animate-spin shrink-0" />
                  ) : stage.status === 'error' ? (
                    <XCircle className="w-4 h-4 text-red-400 mt-0.5 shrink-0" />
                  ) : (
                    <Clock className="w-4 h-4 text-slate-500 mt-0.5 shrink-0" />
                  )}
                  <div className="min-w-0">
                    <p className="font-medium text-slate-200">{stage.label}</p>
                    <p className="text-xs text-slate-400">{stage.message}</p>
                  </div>
                </div>
                <span className="text-xs capitalize text-slate-400 whitespace-nowrap">
                  {stage.status}
                </span>
              </li>
            ))}
          </ul>
        </section>
      )}

      {/* Failed State */}
      {scan.status === 'failed' && (
        <section className="rounded-lg border border-red-500/35 bg-red-500/10 p-6 space-y-2">
          <div className="flex items-center gap-2 text-red-300">
            <AlertCircle className="w-5 h-5" aria-hidden="true" />
            <h2 className="text-base font-semibold">Scan could not be completed</h2>
          </div>
          <p className="text-sm text-red-200/90 leading-relaxed">
            {scan.errorMessage ?? 'The target was unreachable or blocked by safety checks.'}
          </p>
        </section>
      )}

      {/* Completed Assessment Summary */}
      {scan.status === 'completed' && (
        <>
          <section className="grid grid-cols-1 lg:grid-cols-12 gap-4">
            <div className="lg:col-span-4 rounded-lg border border-[#1f2a3e] bg-[#111827] p-6 flex flex-col justify-between">
              <div>
                <p className="text-xs font-medium text-slate-400">Overall Security Assessment</p>
                <div className="mt-2 flex items-baseline gap-2">
                  <span className={`font-mono text-4xl font-semibold tabular-nums ${scoreColorClass(scan.securityScore)}`}>
                    {scan.securityScore ?? '—'}
                  </span>
                  <span className="font-mono text-sm text-slate-500">/100</span>
                </div>
                <p className="mt-1 text-sm font-medium text-slate-200">{scan.assessmentBand}</p>
              </div>
              <p className="mt-4 text-xs text-slate-400 leading-relaxed">
                {scan.assessmentSummary}
              </p>
            </div>

            <div className="lg:col-span-8 rounded-lg border border-[#1f2a3e] bg-[#111827] p-6 flex flex-col justify-between gap-6">
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 text-sm">
                <div>
                  <p className="text-xs text-slate-400">HTTP Status</p>
                  <p className="mt-1 font-mono font-semibold text-slate-100 tabular-nums">
                    {scan.httpStatusCode ?? '—'}
                  </p>
                </div>
                <div>
                  <p className="text-xs text-slate-400">Scan Duration</p>
                  <p className="mt-1 font-mono font-semibold text-slate-100 tabular-nums">
                    {formatDuration(scan.durationMs)}
                  </p>
                </div>
                <div>
                  <p className="text-xs text-slate-400">Redirects</p>
                  <p className="mt-1 font-mono font-semibold text-slate-100 tabular-nums">
                    {scan.redirectCount}
                  </p>
                </div>
                <div>
                  <p className="text-xs text-slate-400">Total Findings</p>
                  <p className="mt-1 font-mono font-semibold text-slate-100 tabular-nums">
                    {scan.totalFindings}
                  </p>
                </div>
              </div>

              <div className="grid grid-cols-5 gap-3 pt-4 border-t border-[#1f2a3e] text-center">
                {[
                  { label: 'Critical', count: scan.criticalCount, color: 'text-red-400' },
                  { label: 'High', count: scan.highCount, color: 'text-orange-400' },
                  { label: 'Medium', count: scan.mediumCount, color: 'text-yellow-400' },
                  { label: 'Low', count: scan.lowCount, color: 'text-sky-400' },
                  { label: 'Info', count: scan.infoCount, color: 'text-slate-400' },
                ].map((item) => (
                  <div key={item.label}>
                    <p className={`font-mono text-2xl font-semibold tabular-nums ${item.color}`}>
                      {item.count}
                    </p>
                    <p className="mt-0.5 text-xs text-slate-400">{item.label}</p>
                  </div>
                ))}
              </div>
            </div>
          </section>

          {/* Findings Table */}
          <section className="rounded-lg border border-[#1f2a3e] bg-[#111827]">
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 px-6 py-4 border-b border-[#1f2a3e]">
              <div className="flex flex-wrap items-center gap-1 p-1 bg-[#0b1120] rounded-md border border-[#1f2a3e]">
                {(
                  [
                    { id: 'all', label: `Issues (${scan.totalFindings})` },
                    { id: 'Critical', label: `Critical (${scan.criticalCount})` },
                    { id: 'High', label: `High (${scan.highCount})` },
                    { id: 'Medium', label: `Medium (${scan.mediumCount})` },
                    { id: 'Low', label: `Low (${scan.lowCount})` },
                    { id: 'Informational', label: `Info (${scan.infoCount})` },
                    { id: 'passed', label: `Passed (${passedCount})` },
                  ] as { id: SeverityFilter; label: string }[]
                ).map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setFilter(tab.id)}
                    className={`px-2.5 py-1.5 text-xs font-medium rounded transition-colors cursor-pointer whitespace-nowrap ${
                      filter === tab.id
                        ? 'bg-[#1e293b] text-slate-100'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>

              <div className="relative w-full lg:w-64">
                <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" aria-hidden="true" />
                <input
                  type="search"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Filter findings..."
                  className="w-full rounded-md border border-[#2a3852] bg-[#0b1120] pl-9 pr-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
                />
              </div>
            </div>

            {filteredFindings.length === 0 ? (
              <div className="px-6 py-10 text-center text-sm text-slate-400">
                No findings match the current filter.
              </div>
            ) : (
              <div className="divide-y divide-[#1f2a3e]">
                {filteredFindings.map((finding) => (
                  <Link
                    key={finding.id}
                    to={`/scans/${scan.id}/findings/${finding.id}`}
                    className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 px-6 py-4 hover:bg-[#162033]/60 transition-colors"
                  >
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                        <SeverityLabel
                          severity={finding.severity}
                          isPass={finding.status === 'pass'}
                        />
                        <span className="text-xs text-slate-400">{finding.module}</span>
                        {finding.scoreDeduction > 0 && (
                          <span className="font-mono text-xs text-slate-500 tabular-nums">
                            -{finding.scoreDeduction} pts
                          </span>
                        )}
                      </div>
                      <p className="text-sm font-medium text-slate-100">{finding.title}</p>
                      <p className="text-xs text-slate-400 line-clamp-2 max-w-3xl">
                        {finding.description}
                      </p>
                    </div>
                    <div className="flex items-center gap-1.5 text-xs font-medium text-sky-400 shrink-0 whitespace-nowrap">
                      Details
                      <ChevronRight className="w-4 h-4" aria-hidden="true" />
                    </div>
                  </Link>
                ))}
              </div>
            )}
          </section>

          {/* Module Checklist */}
          {scan.moduleChecks.length > 0 && (
            <section className="rounded-lg border border-[#1f2a3e] bg-[#111827]">
              <div className="px-6 py-4 border-b border-[#1f2a3e]">
                <h2 className="text-base font-semibold text-slate-100">Module Inspection Checklist</h2>
                <p className="mt-0.5 text-xs text-slate-400">
                  Individual check outcomes recorded during execution
                </p>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-sm text-left border-collapse">
                  <thead>
                    <tr className="border-b border-[#1f2a3e] text-xs font-medium text-slate-400">
                      <th className="py-2.5 px-6">Module</th>
                      <th className="py-2.5 px-4">Check</th>
                      <th className="py-2.5 px-4">Outcome</th>
                      <th className="py-2.5 px-6">Observation</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1f2a3e] text-xs">
                    {scan.moduleChecks.map((check, idx) => (
                      <tr key={`${check.module}-${check.name}-${idx}`}>
                        <td className="py-3 px-6 text-slate-400 whitespace-nowrap">{check.module}</td>
                        <td className="py-3 px-4 font-mono text-slate-200 whitespace-nowrap">{check.name}</td>
                        <td className="py-3 px-4 capitalize whitespace-nowrap">
                          <span
                            className={
                              check.outcome === 'pass'
                                ? 'text-emerald-400'
                                : check.outcome === 'fail'
                                ? 'text-red-400'
                                : check.outcome === 'warning'
                                ? 'text-yellow-400'
                                : 'text-slate-400'
                            }
                          >
                            {check.outcome}
                          </span>
                        </td>
                        <td className="py-3 px-6 text-slate-300">{check.summary}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}
        </>
      )}

      <ConfirmDialog
        open={deleteOpen}
        title="Delete scan record?"
        description={`This will permanently remove scan ${scan.id} and all associated findings from SQLite.`}
        confirmLabel="Delete Scan"
        destructive
        busy={deleting}
        onConfirm={handleDelete}
        onCancel={() => setDeleteOpen(false)}
      />
    </div>
  );
}
