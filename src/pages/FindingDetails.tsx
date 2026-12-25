import { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ArrowLeft, Check, Copy, ExternalLink } from 'lucide-react';
import { api } from '../services/api.ts';
import type { FindingRecord, ScanRecord } from '../types.ts';
import { SeverityLabel } from '../components/SeverityLabel.tsx';

export function FindingDetails() {
  const { id, findingId } = useParams<{ id: string; findingId: string }>();
  const [scan, setScan] = useState<ScanRecord | null>(null);
  const [finding, setFinding] = useState<FindingRecord | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!id || !findingId) return;
    setLoading(true);
    api
      .getFinding(id, Number(findingId))
      .then((data) => {
        setScan(data.scan);
        setFinding(data.finding);
        setError(null);
      })
      .catch((err) => {
        setError(err instanceof Error ? err.message : 'Unable to load finding details.');
      })
      .finally(() => setLoading(false));
  }, [id, findingId]);

  const handleCopySnippet = async () => {
    if (!finding?.secureConfigExample) return;
    try {
      await navigator.clipboard.writeText(finding.secureConfigExample);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard may be blocked in restricted contexts
    }
  };

  if (loading) {
    return (
      <div className="max-w-4xl space-y-5">
        <div className="h-6 w-36 bg-[#111827] rounded animate-pulse" />
        <div className="h-28 rounded-lg border border-[#1f2a3e] bg-[#111827] animate-pulse" />
        <div className="h-80 rounded-lg border border-[#1f2a3e] bg-[#111827] animate-pulse" />
      </div>
    );
  }

  if (error || !finding || !scan) {
    return (
      <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-6">
        <h1 className="text-lg font-semibold text-red-300">Finding not found</h1>
        <p className="mt-1 text-sm text-red-200/80">{error ?? 'The requested finding does not exist.'}</p>
        <Link
          to={id ? `/scans/${id}` : '/history'}
          className="mt-4 inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-sky-600 hover:bg-sky-500 rounded-md"
        >
          <ArrowLeft className="w-4 h-4" />
          Back to Scan Results
        </Link>
      </div>
    );
  }

  const safeRefUrl =
    finding.referenceUrl && /^https?:\/\//i.test(finding.referenceUrl)
      ? finding.referenceUrl
      : null;

  return (
    <div className="max-w-4xl space-y-6">
      <div>
        <Link
          to={`/scans/${scan.id}`}
          className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 hover:text-slate-200"
        >
          <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
          Back to {scan.id}
        </Link>

        <div className="mt-3 flex flex-wrap items-center gap-x-3 gap-y-1">
          <SeverityLabel severity={finding.severity} isPass={finding.status === 'pass'} />
          <span className="text-slate-600" aria-hidden="true">·</span>
          <span className="text-xs text-slate-400">{finding.module}</span>
          <span className="text-slate-600" aria-hidden="true">·</span>
          <span className="font-mono text-xs text-slate-400 tabular-nums">
            Score impact: {finding.scoreDeduction > 0 ? `-${finding.scoreDeduction}` : '0'} pts
          </span>
        </div>

        <h1 className="mt-2 text-2xl font-semibold tracking-tight text-slate-100">
          {finding.title}
        </h1>
        <p className="mt-1 font-mono text-xs text-slate-400 break-all">
          Target: {scan.targetUrl}
        </p>
      </div>

      {/* 1. What was detected? */}
      <section className="rounded-lg border border-[#1f2a3e] bg-[#111827] p-6 space-y-4">
        <h2 className="text-base font-semibold text-slate-100">1. What was detected?</h2>
        <p className="text-sm text-slate-300 leading-relaxed">{finding.description}</p>
        <div className="rounded-md bg-[#0b1120] border border-[#1f2a3e] p-4">
          <p className="text-xs font-medium text-slate-400 mb-1.5">Observed Evidence</p>
          <pre className="font-mono text-xs text-slate-200 whitespace-pre-wrap break-words leading-relaxed">
            {finding.evidence}
          </pre>
        </div>
      </section>

      {/* 2. Why does it matter? */}
      <section className="rounded-lg border border-[#1f2a3e] bg-[#111827] p-6 space-y-3">
        <h2 className="text-base font-semibold text-slate-100">2. Why does it matter?</h2>
        <p className="text-sm text-slate-300 leading-relaxed">{finding.whyItMatters}</p>
        <p className="text-xs text-slate-400 leading-relaxed pt-2 border-t border-[#1f2a3e]">
          {finding.technicalExplanation}
        </p>
      </section>

      {/* 3. How could it affect an application? */}
      <section className="rounded-lg border border-[#1f2a3e] bg-[#111827] p-6 space-y-3">
        <h2 className="text-base font-semibold text-slate-100">
          3. How could it affect an application?
        </h2>
        <p className="text-sm text-slate-300 leading-relaxed">{finding.potentialImpact}</p>
      </section>

      {/* 4. What is the recommended fix? */}
      <section className="rounded-lg border border-[#1f2a3e] bg-[#111827] p-6 space-y-3">
        <h2 className="text-base font-semibold text-slate-100">4. What is the recommended fix?</h2>
        <p className="text-sm text-slate-300 leading-relaxed">{finding.recommendedRemediation}</p>
        {safeRefUrl && (
          <a
            href={safeRefUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1.5 pt-1 text-xs font-medium text-sky-400 hover:text-sky-300"
          >
            Read technical documentation
            <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
          </a>
        )}
      </section>

      {/* 5. Example of a secure configuration */}
      <section className="rounded-lg border border-[#1f2a3e] bg-[#111827] p-6 space-y-3">
        <div className="flex items-center justify-between gap-4">
          <h2 className="text-base font-semibold text-slate-100">
            5. Example of a secure configuration
          </h2>
          <button
            type="button"
            onClick={handleCopySnippet}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-300 border border-[#2a3852] hover:bg-[#162033] rounded-md transition-colors cursor-pointer whitespace-nowrap"
          >
            {copied ? (
              <>
                <Check className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
                Copied
              </>
            ) : (
              <>
                <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                Copy snippet
              </>
            )}
          </button>
        </div>

        <pre className="rounded-md bg-[#0b1120] border border-[#1f2a3e] p-4 font-mono text-xs text-sky-200 overflow-x-auto leading-relaxed">
          <code>{finding.secureConfigExample}</code>
        </pre>
      </section>
    </div>
  );
}
