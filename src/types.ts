export type ScanType =
  | 'headers'
  | 'cookies'
  | 'tls'
  | 'directories'
  | 'misconfigurations'
  | 'complete';

export type ScanStatus = 'pending' | 'running' | 'completed' | 'failed';
export type Severity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Informational';
export type FindingStatus = 'issue' | 'pass';

export interface ModuleCheckItem {
  module: string;
  name: string;
  outcome: 'pass' | 'warning' | 'fail' | 'info' | 'skipped';
  summary: string;
}

export interface FindingRecord {
  id: string;
  ownerId: string;
  scanId: string;
  checkKey: string;
  module: string;
  title: string;
  severity: Severity;
  status: FindingStatus;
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
  createdAt: string;
}

export interface ScanRecord {
  id: string;
  ownerId: string;
  targetUrl: string;
  normalizedUrl: string;
  scanType: ScanType;
  status: 'completed' | 'failed';
  allowLocalLab: boolean;
  authorized: boolean;
  requestTimeoutMs: number;
  followRedirects: boolean;
  httpStatusCode: number | null;
  finalUrl: string | null;
  redirectCount: number;
  serverBanner: string | null;
  responseTimeMs: number | null;
  durationMs: number;
  securityScore: number | null;
  assessmentBand: string | null;
  assessmentSummary: string | null;
  errorMessage: string | null;
  totalFindings: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  infoCount: number;
  moduleChecks: ModuleCheckItem[];
  createdAt: string;
  completedAt: string;
}

export type ScheduleFrequency = 'daily' | 'weekly';

export interface ScanScheduleRecord {
  id: string;
  ownerId: string;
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
  enabled: boolean;
  lastRunAt: string | null;
  lastScanId: string | null;
  nextRunAt: string;
  createdAt: string;
  updatedAt: string;
}

export interface TrendPoint {
  scanId: string;
  dateLabel: string;
  targetHost: string;
  score: number;
  highRiskCount: number;
  mediumLowCount: number;
  totalFindings: number;
}

export interface DashboardStats {
  totalScans: number;
  successfulScans: number;
  failedScans: number;
  totalFindings: number;
  averageScore: number | null;
  activeWebhookCount: number;
  activeScheduleCount: number;
  severityDistribution: {
    severity: Severity;
    count: number;
  }[];
  trendSeries: TrendPoint[];
  recentScans: ScanRecord[];
  latestScan: ScanRecord | null;
}

export interface WebhookRecord {
  id: string;
  ownerId: string;
  name: string;
  url: string;
  minSeverity: 'Critical' | 'High';
  enabled: boolean;
  allowLocalLab: boolean;
  hmacSigned: boolean;
  lastTriggeredAt: string | null;
  lastStatusCode: number | null;
  createdAt: string;
  updatedAt: string;
}

export interface WebhookDeliveryRecord {
  id: string;
  ownerId: string;
  webhookId: string;
  webhookName: string;
  scanId: string | null;
  eventType: 'scan.severity_alert' | 'webhook.test';
  triggerReason: string;
  status: 'delivered' | 'failed';
  responseStatus: number | null;
  durationMs: number | null;
  errorMessage: string | null;
  payloadPreview: string;
  createdAt: string;
}

export interface StatelessScanPayload {
  id: string;
  targetUrl: string;
  normalizedUrl: string;
  scanType: ScanType;
  status: 'completed' | 'failed';
  allowLocalLab: boolean;
  authorized: boolean;
  requestTimeoutMs: number;
  followRedirects: boolean;
  httpStatusCode: number | null;
  finalUrl: string | null;
  redirectCount: number;
  serverBanner: string | null;
  responseTimeMs: number | null;
  durationMs: number;
  securityScore: number | null;
  assessmentBand: string | null;
  assessmentSummary: string | null;
  errorMessage: string | null;
  totalFindings: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  infoCount: number;
  moduleChecks: ModuleCheckItem[];
  findings: Omit<FindingRecord, 'ownerId' | 'scanId' | 'createdAt'>[];
}

export const SCAN_TYPE_OPTIONS: { id: ScanType; label: string; description: string }[] = [
  {
    id: 'complete',
    label: 'Complete Security Scan',
    description: 'Runs all five passive modules and computes a unified posture score.',
  },
  {
    id: 'headers',
    label: 'Security Header Analysis',
    description: 'Checks CSP, HSTS, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, and Permissions-Policy.',
  },
  {
    id: 'cookies',
    label: 'Cookie Security Analysis',
    description: 'Audits Secure, HttpOnly, SameSite, and expiration flags without storing cookie values.',
  },
  {
    id: 'tls',
    label: 'TLS Configuration Analysis',
    description: 'Inspects HTTPS support, certificate trust, hostname match, expiry, and TLS protocol version.',
  },
  {
    id: 'directories',
    label: 'Directory Listing Detection',
    description: 'Checks a small fixed list of safe paths for auto-generated directory indexes.',
  },
  {
    id: 'misconfigurations',
    label: 'Common Misconfiguration Detection',
    description: 'Inspects server version banners, robots.txt, sitemap.xml, security.txt, and dotfile indicators.',
  },
];

export const SCAN_TYPE_LABELS: Record<ScanType, string> = Object.fromEntries(
  SCAN_TYPE_OPTIONS.map((o) => [o.id, o.label])
) as Record<ScanType, string>;

export function formatDateTime(iso: string | null): string {
  if (!iso) return '—';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '—';
  return date.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function formatDuration(ms: number | null): string {
  if (ms === null) return '—';
  if (ms < 1000) return `${ms} ms`;
  return `${(ms / 1000).toFixed(2)} s`;
}
