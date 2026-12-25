import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { Download, Plus, Search, Trash2 } from 'lucide-react';
import { formatUserFacingError } from '../lib/firebase.ts';
import { api } from '../services/api.ts';
import { firestoreService } from '../services/firestoreService.ts';
import { formatDateTime, SCAN_TYPE_LABELS, type ScanRecord } from '../types.ts';
import { scoreColorClass } from '../components/SeverityLabel.tsx';
import { ConfirmDialog } from '../components/ConfirmDialog.tsx';

export function ScanHistory() {
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [pendingDelete, setPendingDelete] = useState<ScanRecord | null>(null);
  const [deleting, setDeleting] = useState(false);

  const loadScans = useCallback(async () => {
    setError(null);
    try {
      const data = await firestoreService.listScans(100);
      setScans(data);
    } catch (err) {
      setError(formatUserFacingError(err, 'Unable to load scan history.'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadScans();
  }, [loadScans]);

  const filteredScans = useMemo(() => {
    const q = search.trim().toLowerCase();
    return scans.filter((s) => {
      if (statusFilter !== 'all' && s.status !== statusFilter) return false;
      if (!q) return true;
      return (
        s.targetUrl.toLowerCase().includes(q) ||
        s.id.toLowerCase().includes(q) ||
        s.scanType.toLowerCase().includes(q)
      );
    });
  }, [scans, search, statusFilter]);

  const handleDownloadPdf = async (scan: ScanRecord) => {
    try {
      const detail = await firestoreService.getScanWithFindings(scan.id);
      if (detail) {
        await api.downloadPdfReport(detail.scan, detail.findings);
      }
    } catch (err) {
      setError(formatUserFacingError(err, 'Failed to download PDF report.'));
    }
  };

  const confirmDelete = async () => {
    if (!pendingDelete) return;
    setDeleting(true);
    try {
      await firestoreService.deleteScan(pendingDelete.id);
      setPendingDelete(null);
      await loadScans();
    } catch (err) {
      setError(formatUserFacingError(err, 'Failed to delete scan.'));
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-100">Scan History</h1>
          <p className="mt-1 text-sm text-slate-400">
            Previously executed assessments saved privately in Cloud Firestore.
          </p>
        </div>
        <Link
          to="/scan/new"
          className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-sky-600 hover:bg-sky-500 rounded-md transition-colors whitespace-nowrap shrink-0"
        >
          <Plus className="w-4 h-4" aria-hidden="true" />
          New Scan
        </Link>
      </div>

      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-1 p-1 rounded-md border border-[#1f2a3e] bg-[#111827] w-fit">
          {[
            { id: 'all', label: 'All' },
            { id: 'completed', label: 'Completed' },
            { id: 'failed', label: 'Failed' },
          ].map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setStatusFilter(tab.id)}
              className={`px-3 py-1.5 text-xs font-medium rounded transition-colors cursor-pointer whitespace-nowrap ${
                statusFilter === tab.id ? 'bg-[#1e293b] text-slate-100' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
        <div className="relative w-full sm:w-72">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" aria-hidden="true" />
          <input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search by target URL or scan ID..."
            className="w-full rounded-md border border-[#1f2a3e] bg-[#111827] pl-9 pr-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
          />
        </div>
      </div>

      {error && (
        <div className="rounded-md border border-red-500/35 bg-red-500/10 p-4 text-sm text-red-300">
          {error}
        </div>
      )}

      <div className="rounded-lg border border-[#1f2a3e] bg-[#111827] overflow-hidden">
        {loading ? (
          <div className="p-6 space-y-3">
            {[0, 1, 2].map((i) => (
              <div key={i} className="h-12 bg-[#162033] rounded animate-pulse" />
            ))}
          </div>
        ) : filteredScans.length === 0 ? (
          <div className="px-6 py-12 text-center space-y-3">
            <p className="text-sm font-medium text-slate-200">No scans found</p>
            <p className="text-xs text-slate-400">
              {search || statusFilter !== 'all'
                ? 'Try adjusting your search query or status filter.'
                : 'Start a new scan to record security assessments in Cloud Firestore.'}
            </p>
            <Link to="/scan/new" className="inline-flex items-center gap-2 mt-2 px-4 py-2 text-sm font-medium text-white bg-sky-600 hover:bg-sky-500 rounded-md">
              <Plus className="w-4 h-4" />
              Start New Scan
            </Link>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm text-left border-collapse">
              <thead>
                <tr className="border-b border-[#1f2a3e] text-xs font-medium text-slate-400">
                  <th className="py-3 px-6">Target URL</th>
                  <th className="py-3 px-4">Scan Type</th>
                  <th className="py-3 px-4">Scan Date</th>
                  <th className="py-3 px-4 text-right">Findings</th>
                  <th className="py-3 px-4 text-right">Score</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-6 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1f2a3e]">
                {filteredScans.map((scan) => (
                  <tr key={scan.id} className="hover:bg-[#162033]/60 transition-colors">
                    <td className="py-3.5 px-6 max-w-[280px]">
                      <p className="font-mono text-xs text-slate-200 truncate">{scan.targetUrl}</p>
                      <p className="font-mono text-[11px] text-slate-500 mt-0.5">{scan.id}</p>
                    </td>
                    <td className="py-3.5 px-4 text-xs text-slate-300 whitespace-nowrap">
                      {SCAN_TYPE_LABELS[scan.scanType] ?? scan.scanType}
                    </td>
                    <td className="py-3.5 px-4 text-xs text-slate-400 whitespace-nowrap tabular-nums">
                      {formatDateTime(scan.createdAt)}
                    </td>
                    <td className="py-3.5 px-4 text-right font-mono text-xs text-slate-200 tabular-nums">
                      {scan.status === 'completed' ? scan.totalFindings : '—'}
                    </td>
                    <td className={`py-3.5 px-4 text-right font-mono text-xs font-semibold tabular-nums ${scoreColorClass(scan.securityScore)}`}>
                      {scan.securityScore !== null ? `${scan.securityScore}/100` : '—'}
                    </td>
                    <td className="py-3.5 px-4 text-xs capitalize whitespace-nowrap">
                      <span className={scan.status === 'completed' ? 'text-emerald-400' : 'text-red-400'}>
                        {scan.status}
                      </span>
                    </td>
                    <td className="py-3.5 px-6 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-3">
                        <Link to={`/scans/${scan.id}`} className="text-xs font-medium text-sky-400 hover:text-sky-300">
                          View Report
                        </Link>
                        {scan.status === 'completed' && (
                          <button
                            type="button"
                            onClick={() => void handleDownloadPdf(scan)}
                            className="text-slate-400 hover:text-slate-100 cursor-pointer"
                            title="Download PDF Report"
                            aria-label={`Download PDF report for ${scan.targetUrl}`}
                          >
                            <Download className="w-4 h-4" />
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => setPendingDelete(scan)}
                          className="text-slate-400 hover:text-red-400 cursor-pointer"
                          title="Delete Scan"
                          aria-label={`Delete scan ${scan.id}`}
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <ConfirmDialog
        open={pendingDelete !== null}
        title="Delete scan record?"
        description={
          pendingDelete
            ? `This permanently deletes ${pendingDelete.id} (${pendingDelete.targetUrl}) and all associated findings from Cloud Firestore.`
            : ''
        }
        confirmLabel="Delete Scan"
        destructive
        busy={deleting}
        onConfirm={confirmDelete}
        onCancel={() => setPendingDelete(null)}
      />
    </div>
  );
}
