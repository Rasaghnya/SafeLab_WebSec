import { AlertCircle, AlertTriangle, CheckCircle2, Info, ShieldAlert } from 'lucide-react';
import type { Severity } from '../types.ts';

export const SEVERITY_STYLES: Record<Severity, { text: string; bar: string; bg: string }> = {
  Critical: { text: 'text-red-400', bar: '#ef4444', bg: 'bg-red-500/12' },
  High: { text: 'text-orange-400', bar: '#f97316', bg: 'bg-orange-500/12' },
  Medium: { text: 'text-yellow-400', bar: '#eab308', bg: 'bg-yellow-500/12' },
  Low: { text: 'text-sky-400', bar: '#38bdf8', bg: 'bg-sky-500/12' },
  Informational: { text: 'text-slate-400', bar: '#94a3b8', bg: 'bg-slate-500/12' },
};

export function SeverityLabel({ severity, isPass = false }: { severity: Severity; isPass?: boolean }) {
  if (isPass) {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-400 whitespace-nowrap">
        <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
        Passed
      </span>
    );
  }

  const style = SEVERITY_STYLES[severity];
  const Icon =
    severity === 'Critical'
      ? ShieldAlert
      : severity === 'High'
      ? AlertTriangle
      : severity === 'Medium'
      ? AlertCircle
      : Info;

  return (
    <span className={`inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap ${style.text}`}>
      <Icon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
      {severity}
    </span>
  );
}

export function scoreColorClass(score: number | null): string {
  if (score === null) return 'text-slate-400';
  if (score >= 90) return 'text-emerald-400';
  if (score >= 75) return 'text-sky-400';
  if (score >= 55) return 'text-yellow-400';
  if (score >= 35) return 'text-orange-400';
  return 'text-red-400';
}
