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

export interface StageLogEntry {
  module: string;
  label: string;
  status: 'pending' | 'running' | 'done' | 'skipped' | 'error';
  message: string;
  timestamp: string;
}

export interface ModuleCheckItem {
  module: string;
  name: string;
  outcome: 'pass' | 'warning' | 'fail' | 'info' | 'skipped';
  summary: string;
}

export interface FindingInput {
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
}

export interface FindingRecord extends FindingInput {
  id: number;
  scanId: string;
  scoreDeduction: number;
  createdAt: string;
}

export interface ScanRecord {
  id: string;
  targetUrl: string;
  normalizedUrl: string;
  scanType: ScanType;
  status: ScanStatus;
  allowLocalLab: boolean;
  authorized: boolean;
  requestTimeoutMs: number;
  followRedirects: boolean;
  httpStatusCode: number | null;
  finalUrl: string | null;
  redirectCount: number;
  serverBanner: string | null;
  responseTimeMs: number | null;
  durationMs: number | null;
  securityScore: number | null;
  assessmentBand: string | null;
  assessmentSummary: string | null;
  progressPercent: number;
  currentStage: string;
  stageLog: StageLogEntry[];
  moduleChecks: ModuleCheckItem[];
  errorMessage: string | null;
  totalFindings: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  infoCount: number;
  createdAt: string;
  completedAt: string | null;
}

export type ScheduleFrequency = 'daily' | 'weekly';

export interface ScanScheduleRecord {
  id: string;
  name: string;
  targetUrl: string;
  scanType: ScanType;
  frequency: ScheduleFrequency;
  runHourUtc: number;
  dayOfWeek: number | null; // 0 = Sunday ... 6 = Saturday
  allowLocalLab: boolean;
  authorized: boolean;
  requestTimeoutMs: number;
  followRedirects: boolean;
  enabled: boolean;
  lastRunAt: string | null;
  lastScanId: string | null;
  nextRunAt: string;
  createdAt: string;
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
  runningScans: number;
  totalFindings: number;
  averageScore: number | null;
  severityDistribution: {
    severity: Severity;
    count: number;
  }[];
  trendSeries: TrendPoint[];
  recentScans: ScanRecord[];
  latestScan: ScanRecord | null;
}

export const SCAN_TYPE_LABELS: Record<ScanType, string> = {
  headers: 'Security Header Analysis',
  cookies: 'Cookie Security Analysis',
  tls: 'TLS Configuration Analysis',
  directories: 'Directory Listing Detection',
  misconfigurations: 'Common Misconfiguration Detection',
  complete: 'Complete Security Scan',
};
