import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Download, FileText, Loader2, Plus } from 'lucide-react';
import { formatUserFacingError } from '../lib/firebase.ts';
import { api } from '../services/api.ts';
import { firestoreService } from '../services/firestoreService.ts';
import { formatDateTime, formatDuration, SCAN_TYPE_LABELS, type ScanRecord } from '../types.ts';
import { scoreColorClass } from '../components/SeverityLabel.tsx';

export function Reports() {
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [downloadingId, setDownloadingId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    firestoreService
      .listScans(100)
      .then((all) => {
        setScans(all.filter((s) => s.status === 'completed'));
        setError(null);
      })
      .catch((err) => setError(formatUserFacingError(err, 'Unable to load reports.')))
      .finally(() => setLoading(false));
  }, []);

  const handleDownloadPdf = async (scan: ScanRecord) => {
    setError(null);
    setDownloadingId(scan.id);
    try {
      const detail = await firestoreService.getScanWithFindings(scan.id);
      if (!detail) {
        throw new Error('Scan record could not be found.');
      }
      await api.downloadPdfReport(detail.scan, detail.findings);
    } catch (err) {
      setError(formatUserFacingError(err, 'Unable to generate PDF report.'));
    } finally {
      setDownloadingId(null);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-100">
          Security Assessment Reports
        </h1>
        <p className="mt-1 text-sm text-slate-400">
          Download structured PDF reports generated directly from your completed Cloud Firestore scan records. Each report includes an executive summary, target metadata, severity breakdown, detailed evidence, and remediation snippets.
        </p>
      </div>

      {error && (
        <div role="alert" className="rounded-md border border-red-500/35 bg-red-500/10 p-4 text-sm text-red-300">
          {error}
        </div>
      )}

      {loading ? (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {[0, 1].map((i) => (
            <div key={i} className="h-44 rounded-lg border border-[#1f2a3e] bg-[#111827] animate-pulse" />
          ))}
        </div>
      ) : scans.length === 0 ? (
        <div className="rounded-lg border border-[#1f2a3e] bg-[#111827] px-6 py-12 text-center space-y-3">
          <FileText className="w-8 h-8 text-slate-500 mx-auto" aria-hidden="true" />
          <p className="text-sm font-medium text-slate-200">No downloadable reports yet</p>
          <p className="text-xs text-slate-400">
            Complete a security scan to generate a downloadable PDF assessment report.
          </p>
          <Link
            to="/scan/new"
            className="inline-flex items-center gap-2 mt-2 px-4 py-2 text-sm font-medium text-white bg-sky-600 hover:bg-sky-500 rounded-md"
          >
            <Plus className="w-4 h-4" />
            Start New Scan
          </Link>
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {scans.map((scan) => {
            const isBusy = downloadingId === scan.id;
            return (
              <article
                key={scan.id}
                className="rounded-lg border border-[#1f2a3e] bg-[#111827] p-6 flex flex-col justify-between gap-5"
              >
                <div className="space-y-2">
                  <div className="flex items-start justify-between gap-4">
                    <div className="min-w-0">
                      <p className="font-mono text-xs text-slate-400">{scan.id}</p>
                      <h2 className="mt-1 font-mono text-sm font-semibold text-slate-100 break-all">
                        {scan.targetUrl}
                      </h2>
                    </div>
                    <div className="text-right shrink-0">
                      <p className={`font-mono text-2xl font-semibold tabular-nums ${scoreColorClass(scan.securityScore)}`}>
                        {scan.securityScore ?? '—'}
                      </p>
                      <p className="text-[11px] text-slate-400">{scan.assessmentBand}</p>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs text-slate-400 tabular-nums">
                    <span>{SCAN_TYPE_LABELS[scan.scanType] ?? scan.scanType}</span>
                    <span aria-hidden="true">·</span>
                    <span>{formatDateTime(scan.completedAt)}</span>
                    <span aria-hidden="true">·</span>
                    <span>{formatDuration(scan.durationMs)}</span>
                  </div>

                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs tabular-nums pt-2">
                    <span className="text-red-400">{scan.criticalCount} Critical</span>
                    <span className="text-orange-400">{scan.highCount} High</span>
                    <span className="text-yellow-400">{scan.mediumCount} Medium</span>
                    <span className="text-sky-400">{scan.lowCount} Low</span>
                    <span className="text-slate-400">{scan.infoCount} Info</span>
                  </div>
                </div>

                <div className="flex items-center justify-between gap-3 pt-4 border-t border-[#1f2a3e]">
                  <Link
                    to={`/scans/${scan.id}`}
                    className="text-xs font-medium text-sky-400 hover:text-sky-300"
                  >
                    Inspect Findings
                  </Link>
                  <button
                    type="button"
                    disabled={isBusy}
                    onClick={() => void handleDownloadPdf(scan)}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-sky-600 hover:bg-sky-500 rounded-md transition-colors whitespace-nowrap cursor-pointer disabled:opacity-60"
                  >
                    {isBusy ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
                    ) : (
                      <Download className="w-3.5 h-3.5" aria-hidden="true" />
                    )}
                    {isBusy ? 'Generating...' : 'Download PDF'}
                  </button>
                </div>
              </article>
            );
          })}
        </div>
      )}
    </div>
  );
}
