import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  ArrowRight,
  CalendarClock,
  Plus,
  RefreshCw,
  ShieldCheck,
  Webhook,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../services/api.ts';
import {
  formatDateTime,
  formatDuration,
  SCAN_TYPE_LABELS,
  type DashboardStats,
} from '../types.ts';
import { scoreColorClass, SEVERITY_STYLES } from '../components/SeverityLabel.tsx';

export function Dashboard() {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadDashboard = async () => {
    setError(null);
    try {
      const data = await api.getDashboard();
      setStats(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load dashboard metrics.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadDashboard();
  }, []);

  if (loading) {
    return (
      <div className="space-y-6">
        <div className="h-8 w-56 bg-[#111827] rounded-md animate-pulse" />
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {[0, 1, 2, 3].map((i) => (
            <div key={i} className="h-28 rounded-lg border border-[#1f2a3e] bg-[#111827] animate-pulse" />
          ))}
        </div>
        <div className="h-72 rounded-lg border border-[#1f2a3e] bg-[#111827] animate-pulse" />
      </div>
    );
  }

  if (error || !stats) {
    return (
      <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-6">
        <h1 className="text-lg font-semibold text-red-300">Unable to load dashboard</h1>
        <p className="mt-1 text-sm text-red-200/80">{error ?? 'Unexpected error occurred.'}</p>
        <button
          type="button"
          onClick={loadDashboard}
          className="mt-4 inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-sky-600 hover:bg-sky-500 rounded-md cursor-pointer"
        >
          <RefreshCw className="w-4 h-4" />
          Retry
        </button>
      </div>
    );
  }

  const criticalCount = stats.severityDistribution.find((d) => d.severity === 'Critical')?.count ?? 0;
  const highCount = stats.severityDistribution.find((d) => d.severity === 'High')?.count ?? 0;
  const mediumCount = stats.severityDistribution.find((d) => d.severity === 'Medium')?.count ?? 0;
  const lowCount = stats.severityDistribution.find((d) => d.severity === 'Low')?.count ?? 0;

  return (
    <div className="space-y-8">
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-100">
            Security Assessment Overview
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Live metrics retrieved directly from SQLite scan records.
          </p>
        </div>
        <div className="flex items-center gap-3 shrink-0">
          <button
            type="button"
            onClick={loadDashboard}
            className="inline-flex items-center gap-2 px-3.5 py-2 text-sm font-medium text-slate-300 border border-[#1f2a3e] hover:bg-[#162033] rounded-md transition-colors cursor-pointer whitespace-nowrap"
          >
            <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
            Refresh
          </button>
          <Link
            to="/scan/new"
            className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-sky-600 hover:bg-sky-500 rounded-md transition-colors whitespace-nowrap"
          >
            <Plus className="w-4 h-4" aria-hidden="true" />
            Start New Scan
          </Link>
        </div>
      </div>

      {/* Primary KPI Row */}
      <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4" aria-label="Summary statistics">
        <div className="rounded-lg border border-[#1f2a3e] bg-[#111827] p-5">
          <p className="text-xs font-medium text-slate-400">Total Scans Performed</p>
          <p className="mt-2 font-mono text-3xl font-semibold text-slate-100 tabular-nums">
            {stats.totalScans}
          </p>
          <p className="mt-2 text-xs text-slate-400 tabular-nums">
            {stats.successfulScans} completed · {stats.failedScans} failed
          </p>
        </div>

        <div className="rounded-lg border border-[#1f2a3e] bg-[#111827] p-5">
          <p className="text-xs font-medium text-slate-400">Successful Scans</p>
          <p className="mt-2 font-mono text-3xl font-semibold text-slate-100 tabular-nums">
            {stats.successfulScans}
          </p>
          <p className="mt-2 text-xs text-slate-400 tabular-nums">
            {stats.averageScore !== null ? `Average posture: ${stats.averageScore}/100` : 'No completed scores yet'}
          </p>
        </div>

        <div className="rounded-lg border border-[#1f2a3e] bg-[#111827] p-5">
          <p className="text-xs font-medium text-slate-400">Total Findings Recorded</p>
          <p className="mt-2 font-mono text-3xl font-semibold text-slate-100 tabular-nums">
            {stats.totalFindings}
          </p>
          <p className="mt-2 text-xs text-slate-400 tabular-nums">
            <span className="text-red-400">{criticalCount} Critical</span>
            <span aria-hidden="true"> · </span>
            <span className="text-orange-400">{highCount} High</span>
          </p>
        </div>

        <div className="rounded-lg border border-[#1f2a3e] bg-[#111827] p-5">
          <p className="text-xs font-medium text-slate-400">Automation Rules</p>
          <p className="mt-2 font-mono text-3xl font-semibold text-slate-100 tabular-nums">
            {stats.activeScheduleCount}
            <span className="text-sm font-normal text-slate-500"> / {stats.activeWebhookCount}</span>
          </p>
          <div className="mt-2 flex items-center gap-2 text-xs">
            <Link
              to="/schedules"
              className="inline-flex items-center gap-1 font-medium text-sky-400 hover:text-sky-300"
            >
              <CalendarClock className="w-3.5 h-3.5" aria-hidden="true" />
              Schedules
            </Link>
            <span className="text-slate-600" aria-hidden="true">·</span>
            <Link
              to="/alerts"
              className="inline-flex items-center gap-1 font-medium text-sky-400 hover:text-sky-300"
            >
              <Webhook className="w-3.5 h-3.5" aria-hidden="true" />
              Alerts
            </Link>
          </div>
        </div>
      </section>

      {/* Empty State when no scans have been run */}
      {stats.totalScans === 0 ? (
        <section className="rounded-lg border border-[#1f2a3e] bg-[#111827] p-8 sm:p-10">
          <div className="max-w-2xl">
            <div className="flex items-center gap-2.5 text-sky-400">
              <ShieldCheck className="w-5 h-5" aria-hidden="true" />
              <span className="text-sm font-medium">Database ready · 0 scans stored</span>
            </div>
            <h2 className="mt-3 text-xl font-semibold text-slate-100">
              Run your first authorized security assessment
            </h2>
            <p className="mt-2 text-sm text-slate-400 leading-relaxed">
              SafeLab intentionally displays zero fabricated statistics. Start a scan against a website you own or have explicit permission to assess, and real findings from the scanning engine will populate these charts and tables from SQLite.
            </p>
            <div className="mt-6 flex flex-wrap items-center gap-3">
              <Link
                to="/scan/new"
                className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium text-white bg-sky-600 hover:bg-sky-500 rounded-md transition-colors whitespace-nowrap"
              >
                <Plus className="w-4 h-4" aria-hidden="true" />
                Launch First Scan
              </Link>
              <Link
                to="/alerts"
                className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium text-slate-300 border border-[#26324a] hover:bg-[#162033] rounded-md transition-colors whitespace-nowrap"
              >
                Configure Webhook Alerts
              </Link>
            </div>
          </div>

          <div className="mt-8 pt-6 border-t border-[#1f2a3e] grid grid-cols-1 md:grid-cols-3 gap-6 text-sm">
            <div>
              <p className="font-medium text-slate-200">Passive Checks Only</p>
              <p className="mt-1 text-slate-400 leading-relaxed">
                Inspects security headers, cookie flags, TLS certificates, fixed safe paths, and passive exposure indicators without exploitation.
              </p>
            </div>
            <div>
              <p className="font-medium text-slate-200">Transparent Scoring Rubric</p>
              <p className="mt-1 text-slate-400 leading-relaxed">
                Base score starts at 100. Critical (-25), High (-15), Medium (-8), Low (-4), Informational (0). Missing headers are never Critical.
              </p>
            </div>
            <div>
              <p className="font-medium text-slate-200">Automated Alert Webhooks</p>
              <p className="mt-1 text-slate-400 leading-relaxed">
                Completed scans containing Critical or High findings can notify configured HTTPS endpoints with HMAC-SHA256 signed payloads.
              </p>
            </div>
          </div>
        </section>
      ) : (
        <>
          {/* Severity Chart + Latest Scan Summary */}
          <section className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
            <div className="lg:col-span-7 rounded-lg border border-[#1f2a3e] bg-[#111827] p-6 flex flex-col">
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <div>
                  <h2 className="text-base font-semibold text-slate-100">
                    Security Findings Distribution
                  </h2>
                  <p className="mt-0.5 text-xs text-slate-400">
                    Aggregated across all completed scans in SQLite
                  </p>
                </div>
                <div className="flex items-center gap-3 text-xs tabular-nums">
                  <span className="text-yellow-400">{mediumCount} Medium</span>
                  <span className="text-slate-600" aria-hidden="true">·</span>
                  <span className="text-sky-400">{lowCount} Low</span>
                </div>
              </div>

              <div className="mt-6 h-60 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={stats.severityDistribution}
                    margin={{ top: 8, right: 12, left: -16, bottom: 4 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#1f2a3e" vertical={false} />
                    <XAxis
                      dataKey="severity"
                      stroke="#64748b"
                      tick={{ fill: '#94a3b8', fontSize: 12 }}
                      axisLine={{ stroke: '#1f2a3e' }}
                      tickLine={false}
                    />
                    <YAxis
                      allowDecimals={false}
                      stroke="#64748b"
                      tick={{ fill: '#94a3b8', fontSize: 12 }}
                      axisLine={false}
                      tickLine={false}
                    />
                    <Tooltip
                      cursor={{ fill: 'rgba(148,163,184,0.08)' }}
                      contentStyle={{
                        backgroundColor: '#0e1526',
                        borderColor: '#1f2a3e',
                        borderRadius: '6px',
                        color: '#f1f5f9',
                        fontSize: '12px',
                      }}
                    />
                    <Bar dataKey="count" radius={[4, 4, 0, 0]} maxBarSize={54}>
                      {stats.severityDistribution.map((entry) => (
                        <Cell
                          key={entry.severity}
                          fill={SEVERITY_STYLES[entry.severity].bar}
                        />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="lg:col-span-5 rounded-lg border border-[#1f2a3e] bg-[#111827] p-6 flex flex-col justify-between">
              <div>
                <h2 className="text-base font-semibold text-slate-100">Latest Scan Summary</h2>
                {stats.latestScan ? (
                  <div className="mt-4 space-y-4">
                    <div>
                      <p className="text-xs text-slate-400">Target URL</p>
                      <p className="mt-1 font-mono text-sm text-slate-100 break-all">
                        {stats.latestScan.targetUrl}
                      </p>
                    </div>
                    <div className="flex items-baseline justify-between gap-4 border-t border-[#1f2a3e] pt-4">
                      <div>
                        <p className="text-xs text-slate-400">Posture Score</p>
                        <p
                          className={`mt-1 font-mono text-3xl font-semibold tabular-nums ${scoreColorClass(
                            stats.latestScan.securityScore
                          )}`}
                        >
                          {stats.latestScan.securityScore ?? '—'}
                          <span className="text-sm text-slate-500">/100</span>
                        </p>
                      </div>
                      <div className="text-right">
                        <p className="text-xs text-slate-400">Assessment</p>
                        <p className="mt-1 text-sm font-medium text-slate-200">
                          {stats.latestScan.assessmentBand ?? 'Completed'}
                        </p>
                      </div>
                    </div>
                    <p className="text-xs text-slate-400 leading-relaxed">
                      {stats.latestScan.assessmentSummary}
                    </p>
                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs tabular-nums text-slate-400">
                      <span>{stats.latestScan.totalFindings} findings</span>
                      <span aria-hidden="true">·</span>
                      <span>HTTP {stats.latestScan.httpStatusCode ?? '—'}</span>
                      <span aria-hidden="true">·</span>
                      <span>{formatDuration(stats.latestScan.durationMs)}</span>
                    </div>
                  </div>
                ) : (
                  <p className="mt-4 text-sm text-slate-400">
                    No completed scans available yet.
                  </p>
                )}
              </div>

              {stats.latestScan && (
                <div className="mt-6 pt-4 border-t border-[#1f2a3e] flex items-center justify-between gap-4">
                  <Link
                    to={`/scans/${stats.latestScan.id}`}
                    className="inline-flex items-center gap-1.5 text-sm font-medium text-sky-400 hover:text-sky-300"
                  >
                    View Full Report
                    <ArrowRight className="w-4 h-4" aria-hidden="true" />
                  </Link>
                  <a
                    href={api.getPdfDownloadUrl(stats.latestScan.id)}
                    className="text-xs font-medium text-slate-300 hover:text-white"
                  >
                    Download PDF
                  </a>
                </div>
              )}
            </div>
          </section>

          {/* Trend Analytics Over Completed Scans */}
          <section className="rounded-lg border border-[#1f2a3e] bg-[#111827] p-6">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div>
                <h2 className="text-base font-semibold text-slate-100">
                  Posture Score Trend Analytics
                </h2>
                <p className="mt-0.5 text-xs text-slate-400">
                  Chronological score trajectory across the last {stats.trendSeries.length} completed assessment(s)
                </p>
              </div>
              <Link
                to="/schedules"
                className="inline-flex items-center gap-1.5 text-xs font-medium text-sky-400 hover:text-sky-300 whitespace-nowrap"
              >
                <CalendarClock className="w-3.5 h-3.5" aria-hidden="true" />
                Configure recurring scans
              </Link>
            </div>

            {stats.trendSeries.length < 2 ? (
              <div className="mt-5 rounded-md border border-[#1f2a3e] bg-[#0b1120]/70 px-5 py-7 text-center text-xs text-slate-400">
                Complete at least 2 scans (manual or scheduled daily/weekly) to visualize posture score trends over time.
              </div>
            ) : (
              <div className="mt-5 h-56 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart
                    data={stats.trendSeries}
                    margin={{ top: 10, right: 12, left: -16, bottom: 4 }}
                  >
                    <defs>
                      <linearGradient id="scoreTrendFill" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#38bdf8" stopOpacity={0.28} />
                        <stop offset="95%" stopColor="#38bdf8" stopOpacity={0} />
                      </linearGradient>
                    </defs>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1f2a3e" vertical={false} />
                    <XAxis
                      dataKey="dateLabel"
                      stroke="#64748b"
                      tick={{ fill: '#94a3b8', fontSize: 12 }}
                      axisLine={{ stroke: '#1f2a3e' }}
                      tickLine={false}
                    />
                    <YAxis
                      domain={[0, 100]}
                      stroke="#64748b"
                      tick={{ fill: '#94a3b8', fontSize: 12 }}
                      axisLine={false}
                      tickLine={false}
                    />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0e1526',
                        borderColor: '#1f2a3e',
                        borderRadius: '6px',
                        color: '#f1f5f9',
                        fontSize: '12px',
                      }}
                    />
                    <Area
                      type="monotone"
                      dataKey="score"
                      name="Security Score"
                      stroke="#38bdf8"
                      strokeWidth={2}
                      fillOpacity={1}
                      fill="url(#scoreTrendFill)"
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            )}
          </section>

          {/* Recent Scan History */}
          <section className="rounded-lg border border-[#1f2a3e] bg-[#111827]">
            <div className="flex items-center justify-between gap-4 px-6 py-4 border-b border-[#1f2a3e]">
              <h2 className="text-base font-semibold text-slate-100">Recent Scan History</h2>
              <Link
                to="/history"
                className="text-xs font-medium text-sky-400 hover:text-sky-300 whitespace-nowrap"
              >
                View all scans
              </Link>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-sm text-left border-collapse">
                <thead>
                  <tr className="border-b border-[#1f2a3e] text-xs font-medium text-slate-400">
                    <th className="py-3 px-6">Target</th>
                    <th className="py-3 px-4">Scan Type</th>
                    <th className="py-3 px-4">Date</th>
                    <th className="py-3 px-4 text-right">Score</th>
                    <th className="py-3 px-4 text-right">Findings</th>
                    <th className="py-3 px-4">Status</th>
                    <th className="py-3 px-6 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1f2a3e]">
                  {stats.recentScans.map((scan) => (
                    <tr key={scan.id} className="hover:bg-[#162033]/60 transition-colors">
                      <td className="py-3.5 px-6 font-mono text-xs text-slate-200 max-w-[260px] truncate">
                        {scan.targetUrl}
                      </td>
                      <td className="py-3.5 px-4 text-xs text-slate-300 whitespace-nowrap">
                        {SCAN_TYPE_LABELS[scan.scanType] ?? scan.scanType}
                      </td>
                      <td className="py-3.5 px-4 text-xs text-slate-400 whitespace-nowrap tabular-nums">
                        {formatDateTime(scan.createdAt)}
                      </td>
                      <td className={`py-3.5 px-4 text-right font-mono text-xs font-semibold tabular-nums ${scoreColorClass(scan.securityScore)}`}>
                        {scan.securityScore !== null ? `${scan.securityScore}/100` : '—'}
                      </td>
                      <td className="py-3.5 px-4 text-right font-mono text-xs text-slate-300 tabular-nums">
                        {scan.status === 'completed' ? scan.totalFindings : '—'}
                      </td>
                      <td className="py-3.5 px-4 text-xs capitalize whitespace-nowrap">
                        <span
                          className={
                            scan.status === 'completed'
                              ? 'text-emerald-400'
                              : scan.status === 'failed'
                              ? 'text-red-400'
                              : 'text-sky-400'
                          }
                        >
                          {scan.status}
                        </span>
                      </td>
                      <td className="py-3.5 px-6 text-right whitespace-nowrap">
                        <Link
                          to={`/scans/${scan.id}`}
                          className="text-xs font-medium text-sky-400 hover:text-sky-300"
                        >
                          View
                        </Link>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}
    </div>
  );
}
