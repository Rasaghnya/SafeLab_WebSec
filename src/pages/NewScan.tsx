import { useState, type FormEvent } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { AlertCircle, Check, Lock, Play, Shield } from 'lucide-react';
import { api } from '../services/api.ts';
import { SCAN_TYPE_OPTIONS, type ScanType } from '../types.ts';

function validateUrlClientSide(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return 'Please enter a target URL.';
  if (!/^https?:\/\//i.test(trimmed)) {
    return 'Target URL must begin with http:// or https://.';
  }
  try {
    const parsed = new URL(trimmed);
    if (!parsed.hostname) return 'Target URL must include a valid hostname.';
    if (parsed.username || parsed.password) {
      return 'URLs containing embedded usernames or passwords are not permitted.';
    }
    return null;
  } catch {
    return 'Please enter a valid HTTP or HTTPS URL.';
  }
}

export function NewScan() {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const initialTarget = searchParams.get('target') ?? '';

  const [targetUrl, setTargetUrl] = useState(initialTarget);
  const [scanType, setScanType] = useState<ScanType>('complete');
  const [timeoutSec, setTimeoutSec] = useState(6);
  const [followRedirects, setFollowRedirects] = useState(true);
  const [allowLocalLab, setAllowLocalLab] = useState(false);
  const [authorized, setAuthorized] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [touchedUrl, setTouchedUrl] = useState(false);

  const clientUrlError = touchedUrl ? validateUrlClientSide(targetUrl) : null;

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setTouchedUrl(true);
    setError(null);

    const urlError = validateUrlClientSide(targetUrl);
    if (urlError) {
      setError(urlError);
      return;
    }

    if (!authorized) {
      setError('You must confirm explicit authorization before starting a scan.');
      return;
    }

    setSubmitting(true);
    try {
      const { scan } = await api.startScan({
        targetUrl: targetUrl.trim(),
        scanType,
        authorized,
        allowLocalLab,
        requestTimeoutMs: timeoutSec * 1000,
        followRedirects,
      });
      navigate(`/scans/${scan.id}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to start security scan.');
      setSubmitting(false);
    }
  };

  return (
    <div className="max-w-3xl space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-100">
          Start New Security Scan
        </h1>
        <p className="mt-1 text-sm text-slate-400">
          Run passive, non-invasive configuration checks against a website you own or are explicitly authorized to assess.
        </p>
      </div>

      <form onSubmit={handleSubmit} className="space-y-6" noValidate>
        {/* Target URL */}
        <section className="rounded-lg border border-[#1f2a3e] bg-[#111827] p-6 space-y-4">
          <div>
            <label htmlFor="target-url" className="block text-sm font-medium text-slate-200">
              Target URL
            </label>
            <p className="mt-0.5 text-xs text-slate-400">
              Must use <span className="font-mono text-slate-300">https://</span> or{' '}
              <span className="font-mono text-slate-300">http://</span>. Private and loopback addresses are blocked by default.
            </p>
            <input
              id="target-url"
              type="url"
              required
              value={targetUrl}
              onChange={(e) => {
                setTargetUrl(e.target.value);
                if (error) setError(null);
              }}
              onBlur={() => setTouchedUrl(true)}
              placeholder="https://example.com"
              className="mt-3 w-full rounded-md border border-[#2a3852] bg-[#0b1120] px-3.5 py-2.5 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
            {clientUrlError && (
              <p className="mt-2 text-xs text-red-400">{clientUrlError}</p>
            )}
          </div>
        </section>

        {/* Scan Type */}
        <section className="rounded-lg border border-[#1f2a3e] bg-[#111827] p-6 space-y-4">
          <div>
            <h2 className="text-sm font-medium text-slate-200">Scan Type</h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Choose a full posture assessment or target an individual scanning module.
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3" role="radiogroup" aria-label="Scan type">
            {SCAN_TYPE_OPTIONS.map((option) => {
              const selected = scanType === option.id;
              return (
                <button
                  key={option.id}
                  type="button"
                  role="radio"
                  aria-checked={selected}
                  onClick={() => setScanType(option.id)}
                  className={`text-left rounded-md border p-4 transition-colors cursor-pointer ${
                    selected
                      ? 'border-sky-500 bg-sky-500/10'
                      : 'border-[#1f2a3e] bg-[#0b1120]/60 hover:border-[#334155]'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <span className="text-sm font-medium text-slate-100">{option.label}</span>
                    <span
                      className={`mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded-full border ${
                        selected ? 'border-sky-400 bg-sky-500 text-slate-950' : 'border-slate-600'
                      }`}
                    >
                      {selected && <Check className="w-2.5 h-2.5 stroke-[3]" aria-hidden="true" />}
                    </span>
                  </div>
                  <p className="mt-1.5 text-xs text-slate-400 leading-relaxed">
                    {option.description}
                  </p>
                </button>
              );
            })}
          </div>
        </section>

        {/* Scan Configuration */}
        <section className="rounded-lg border border-[#1f2a3e] bg-[#111827] p-6 space-y-5">
          <div>
            <h2 className="text-sm font-medium text-slate-200">Scan Configuration</h2>
            <p className="mt-0.5 text-xs text-slate-400">
              All outbound requests enforce strict timeouts, DNS checks, and a 256 KB response size cap.
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-5">
            <div>
              <label htmlFor="timeout-sec" className="block text-xs font-medium text-slate-300">
                Request Timeout (seconds)
              </label>
              <select
                id="timeout-sec"
                value={timeoutSec}
                onChange={(e) => setTimeoutSec(Number(e.target.value))}
                className="mt-2 w-full rounded-md border border-[#2a3852] bg-[#0b1120] px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
              >
                <option value={3}>3 seconds (strict)</option>
                <option value={6}>6 seconds (recommended)</option>
                <option value={10}>10 seconds (slow targets)</option>
              </select>
            </div>

            <div className="flex flex-col justify-end space-y-3">
              <label className="flex items-start gap-2.5 text-sm text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={followRedirects}
                  onChange={(e) => setFollowRedirects(e.target.checked)}
                  className="mt-0.5 h-4 w-4 accent-sky-500 rounded"
                />
                <span>
                  <span className="font-medium text-slate-200">Follow safe HTTP redirects</span>
                  <span className="block text-xs text-slate-400">
                    Re-validates every redirect destination (max 5 hops).
                  </span>
                </span>
              </label>
            </div>
          </div>

          <div className="border-t border-[#1f2a3e] pt-4">
            <label className="flex items-start gap-2.5 text-sm text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={allowLocalLab}
                onChange={(e) => setAllowLocalLab(e.target.checked)}
                className="mt-0.5 h-4 w-4 accent-sky-500 rounded"
              />
              <span>
                <span className="font-medium text-slate-200">Enable Local Lab Mode</span>
                <span className="block text-xs text-slate-400 mt-0.5">
                  Allows loopback targets (<span className="font-mono">localhost</span> / <span className="font-mono">127.0.0.1</span>) for testing local student lab applications. Private LAN ranges and cloud metadata addresses remain blocked.
                </span>
              </span>
            </label>
          </div>
        </section>

        {/* Authorization Confirmation */}
        <section className="rounded-lg border border-[#1f2a3e] bg-[#111827] p-6 space-y-4">
          <div className="flex items-center gap-2 text-slate-200">
            <Lock className="w-4 h-4 text-sky-400" aria-hidden="true" />
            <h2 className="text-sm font-medium">Authorization Confirmation</h2>
          </div>

          <label className="flex items-start gap-3 text-sm text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={authorized}
              onChange={(e) => {
                setAuthorized(e.target.checked);
                if (error) setError(null);
              }}
              className="mt-0.5 h-4 w-4 accent-sky-500 rounded"
            />
            <span className="leading-relaxed">
              I confirm that I own the target web application or have explicit written authorization to perform this non-invasive security configuration assessment.
            </span>
          </label>
        </section>

        {error && (
          <div
            role="alert"
            className="flex items-start gap-3 rounded-md border border-red-500/35 bg-red-500/10 p-4 text-sm text-red-300"
          >
            <AlertCircle className="w-4 h-4 mt-0.5 shrink-0" aria-hidden="true" />
            <span>{error}</span>
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-4 pt-2">
          <div className="flex items-center gap-2 text-xs text-slate-400">
            <Shield className="w-3.5 h-3.5 text-slate-500" aria-hidden="true" />
            <span>Cookie values and secrets are never collected or saved.</span>
          </div>

          <button
            type="submit"
            disabled={submitting}
            className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-medium text-white bg-sky-600 hover:bg-sky-500 rounded-md transition-colors cursor-pointer disabled:opacity-60 whitespace-nowrap"
          >
            <Play className="w-4 h-4" aria-hidden="true" />
            {submitting ? 'Starting Scan...' : 'Start Security Scan'}
          </button>
        </div>
      </form>
    </div>
  );
}
