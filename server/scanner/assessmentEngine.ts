import crypto from 'node:crypto';
import {
  completeScanRecord,
  createScanRecord,
  failScanRecord,
  getFindingsForScan,
  getScanById,
  updateScanProgress,
  type FinalizedFindingInsert,
} from '../db.ts';
import {
  safeFetchUrl,
  sanitizeHeaderDisplay,
  validateAndResolveTarget,
  type SafeHttpResponse,
} from '../safety.ts';
import type {
  FindingInput,
  ModuleCheckItem,
  ScanRecord,
  ScanType,
  Severity,
  StageLogEntry,
} from '../types.ts';
import { triggerSeverityWebhooksForScan } from '../webhookNotifier.ts';
import { runCookieScanner } from './cookieScanner.ts';
import { runDirectoryScanner } from './directoryScanner.ts';
import { runHeaderScanner } from './headerScanner.ts';
import { runMisconfigurationScanner } from './misconfigurationScanner.ts';
import { runTlsScanner } from './tlsScanner.ts';

/**
 * Transparent, documented scoring rubric:
 * Base score = 100
 * Deductions apply ONCE per unique finding (deduplicated by checkKey):
 *   Critical      : -25 points (e.g., expired/untrusted TLS cert, exposed .env/.git)
 *   High          : -15 points (e.g., plain HTTP target, deprecated TLS, sensitive cookie flags)
 *   Medium        : -8  points (e.g., missing CSP/HSTS, open directory listing)
 *   Low           : -4  points (e.g., missing XCTO/XFO/Referrer-Policy, verbose Server version)
 *   Informational :  0  points (hygiene notes, passing checks, robots.txt presence)
 */
export const SEVERITY_DEDUCTIONS: Record<Severity, number> = {
  Critical: 25,
  High: 15,
  Medium: 8,
  Low: 4,
  Informational: 0,
};

export function classifyScoreBand(score: number): { band: string; summary: string } {
  if (score >= 90) {
    return {
      band: 'Strong Posture',
      summary: 'Strong baseline configuration with minimal or no misconfigurations observed in the assessed modules.',
    };
  }
  if (score >= 75) {
    return {
      band: 'Good Posture',
      summary: 'Solid security baseline with a few low-to-medium hardening opportunities worth addressing.',
    };
  }
  if (score >= 55) {
    return {
      band: 'Moderate Risk',
      summary: 'Several missing defenses or misconfigurations were detected that increase exposure if left unaddressed.',
    };
  }
  if (score >= 35) {
    return {
      band: 'Elevated Risk',
      summary: 'Multiple important security controls are missing or misconfigured; prioritize high-severity remediations first.',
    };
  }
  return {
    band: 'Poor Posture',
    summary: 'Critical or multiple high-severity configuration issues were observed and require immediate remediation.',
  };
}

function buildInitialStageLog(scanType: ScanType): StageLogEntry[] {
  const now = new Date().toISOString();
  const stages: StageLogEntry[] = [
    { module: 'preflight', label: 'URL Validation & Safe Fetch', status: 'pending', message: 'Waiting to start', timestamp: now },
  ];
  if (scanType === 'headers' || scanType === 'complete') {
    stages.push({ module: 'headers', label: 'Security Header Analysis', status: 'pending', message: 'Queued', timestamp: now });
  }
  if (scanType === 'cookies' || scanType === 'complete') {
    stages.push({ module: 'cookies', label: 'Cookie Security Analysis', status: 'pending', message: 'Queued', timestamp: now });
  }
  if (scanType === 'tls' || scanType === 'complete') {
    stages.push({ module: 'tls', label: 'TLS Configuration Analysis', status: 'pending', message: 'Queued', timestamp: now });
  }
  if (scanType === 'directories' || scanType === 'complete') {
    stages.push({ module: 'directories', label: 'Directory Listing Detection', status: 'pending', message: 'Queued', timestamp: now });
  }
  if (scanType === 'misconfigurations' || scanType === 'complete') {
    stages.push({ module: 'misconfigurations', label: 'Common Misconfiguration Detection', status: 'pending', message: 'Queued', timestamp: now });
  }
  stages.push({ module: 'assessment', label: 'Assessment Scoring & Alerts', status: 'pending', message: 'Queued', timestamp: now });
  return stages;
}

function setStageStatus(
  log: StageLogEntry[],
  moduleKey: string,
  status: StageLogEntry['status'],
  message: string
): void {
  const entry = log.find((s) => s.module === moduleKey);
  if (entry) {
    entry.status = status;
    entry.message = message;
    entry.timestamp = new Date().toISOString();
  }
}

export function deduplicateAndScoreFindings(rawFindings: FindingInput[]): {
  findings: FinalizedFindingInsert[];
  score: number;
  band: string;
  summary: string;
} {
  const seen = new Map<string, FindingInput>();
  for (const item of rawFindings) {
    if (!seen.has(item.checkKey)) {
      seen.set(item.checkKey, item);
    }
  }

  let totalDeduction = 0;
  const finalized: FinalizedFindingInsert[] = [];

  for (const item of seen.values()) {
    const deduction = item.status === 'issue' ? SEVERITY_DEDUCTIONS[item.severity] : 0;
    totalDeduction += deduction;
    finalized.push({
      ...item,
      scoreDeduction: deduction,
    });
  }

  const score = Math.max(0, Math.min(100, 100 - totalDeduction));
  const { band, summary } = classifyScoreBand(score);

  return {
    findings: finalized,
    score,
    band,
    summary,
  };
}

export interface StartScanParams {
  targetUrl: string;
  scanType: ScanType;
  allowLocalLab: boolean;
  authorized: boolean;
  requestTimeoutMs: number;
  followRedirects: boolean;
}

export async function initiateScan(params: StartScanParams): Promise<ScanRecord> {
  // Pre-validate URL & DNS synchronously so bad requests receive clear 400 errors immediately
  const preValidated = await validateAndResolveTarget(params.targetUrl, params.allowLocalLab);
  const scanId = `SL-${new Date().toISOString().slice(0, 10).replace(/-/g, '')}-${crypto.randomUUID().slice(0, 6).toUpperCase()}`;
  const stageLog = buildInitialStageLog(params.scanType);

  const scan = createScanRecord({
    id: scanId,
    targetUrl: params.targetUrl.trim(),
    normalizedUrl: preValidated.normalizedUrl,
    scanType: params.scanType,
    allowLocalLab: params.allowLocalLab,
    authorized: params.authorized,
    requestTimeoutMs: params.requestTimeoutMs,
    followRedirects: params.followRedirects,
    stageLog,
  });

  // Run scanning workflow asynchronously so client gets immediate ID + live polling progress
  setImmediate(() => {
    void executeScanWorkflow(scanId, params, stageLog);
  });

  return scan;
}

async function executeScanWorkflow(
  scanId: string,
  params: StartScanParams,
  stageLog: StageLogEntry[]
): Promise<void> {
  const startedAt = Date.now();
  const collectedFindings: FindingInput[] = [];
  const collectedChecks: ModuleCheckItem[] = [];

  try {
    setStageStatus(stageLog, 'preflight', 'running', 'Connecting safely to validated target...');
    updateScanProgress(scanId, 12, 'Fetching initial HTTP response', stageLog);

    const response: SafeHttpResponse = await safeFetchUrl(params.targetUrl, {
      allowLocalLab: params.allowLocalLab,
      timeoutMs: params.requestTimeoutMs,
      followRedirects: params.followRedirects,
      method: 'GET',
    });

    const finalValidated = await validateAndResolveTarget(response.url, params.allowLocalLab);

    setStageStatus(
      stageLog,
      'preflight',
      'done',
      `Received HTTP ${response.statusCode} (${response.responseTimeMs}ms, ${response.redirectCount} redirect(s))`
    );
    updateScanProgress(scanId, 24, 'Initial response received', stageLog);

    // Module 1: Security Header Analysis
    if (params.scanType === 'headers' || params.scanType === 'complete') {
      setStageStatus(stageLog, 'headers', 'running', 'Analyzing HTTP security headers...');
      updateScanProgress(scanId, 34, 'Running Security Header Analysis', stageLog);
      const res = runHeaderScanner(response);
      collectedFindings.push(...res.findings);
      collectedChecks.push(...res.checks);
      setStageStatus(stageLog, 'headers', 'done', `Completed (${res.checks.length} checks)`);
      updateScanProgress(scanId, 44, 'Security Header Analysis finished', stageLog);
    }

    // Module 2: Cookie Security Analysis
    if (params.scanType === 'cookies' || params.scanType === 'complete') {
      setStageStatus(stageLog, 'cookies', 'running', 'Inspecting Set-Cookie attribute flags...');
      updateScanProgress(scanId, 52, 'Running Cookie Security Analysis', stageLog);
      const res = runCookieScanner(response);
      collectedFindings.push(...res.findings);
      collectedChecks.push(...res.checks);
      setStageStatus(stageLog, 'cookies', 'done', `Completed (${res.checks.length} checks)`);
      updateScanProgress(scanId, 60, 'Cookie Security Analysis finished', stageLog);
    }

    // Module 3: TLS Configuration Analysis
    if (params.scanType === 'tls' || params.scanType === 'complete') {
      setStageStatus(stageLog, 'tls', 'running', 'Inspecting TLS certificate and protocol...');
      updateScanProgress(scanId, 66, 'Running TLS Configuration Analysis', stageLog);
      const res = await runTlsScanner(finalValidated, params.requestTimeoutMs);
      collectedFindings.push(...res.findings);
      collectedChecks.push(...res.checks);
      setStageStatus(stageLog, 'tls', 'done', `Completed (${res.checks.length} checks)`);
      updateScanProgress(scanId, 74, 'TLS Configuration Analysis finished', stageLog);
    }

    // Module 4: Directory Listing Detection
    if (params.scanType === 'directories' || params.scanType === 'complete') {
      setStageStatus(stageLog, 'directories', 'running', 'Checking fixed list of safe paths...');
      updateScanProgress(scanId, 80, 'Running Directory Listing Detection', stageLog);
      const res = await runDirectoryScanner(response.url, {
        allowLocalLab: params.allowLocalLab,
        timeoutMs: params.requestTimeoutMs,
      });
      collectedFindings.push(...res.findings);
      collectedChecks.push(...res.checks);
      setStageStatus(stageLog, 'directories', 'done', `Completed (${res.checks.length} paths checked)`);
      updateScanProgress(scanId, 86, 'Directory Listing Detection finished', stageLog);
    }

    // Module 5: Common Misconfiguration Detection
    if (params.scanType === 'misconfigurations' || params.scanType === 'complete') {
      setStageStatus(stageLog, 'misconfigurations', 'running', 'Inspecting passive misconfiguration indicators...');
      updateScanProgress(scanId, 90, 'Running Common Misconfiguration Detection', stageLog);
      const res = await runMisconfigurationScanner(response, {
        allowLocalLab: params.allowLocalLab,
        timeoutMs: params.requestTimeoutMs,
      });
      collectedFindings.push(...res.findings);
      collectedChecks.push(...res.checks);
      setStageStatus(stageLog, 'misconfigurations', 'done', `Completed (${res.checks.length} checks)`);
    }

    // Module 6: Centralized Assessment Engine (deduplicate + score + persist)
    setStageStatus(stageLog, 'assessment', 'running', 'Calculating security score and storing results...');
    updateScanProgress(scanId, 95, 'Finalizing assessment & checking webhook alerts', stageLog);

    const assessed = deduplicateAndScoreFindings(collectedFindings);
    const serverBanner = sanitizeHeaderDisplay(response.headers['server']).trim() || null;
    const durationMs = Date.now() - startedAt;

    setStageStatus(
      stageLog,
      'assessment',
      'done',
      `Score ${assessed.score}/100 (${assessed.band}) saved to SQLite`
    );

    completeScanRecord({
      scanId,
      httpStatusCode: response.statusCode,
      finalUrl: response.url,
      redirectCount: response.redirectCount,
      serverBanner,
      responseTimeMs: response.responseTimeMs,
      durationMs,
      securityScore: assessed.score,
      assessmentBand: assessed.band,
      assessmentSummary: assessed.summary,
      stageLog,
      moduleChecks: collectedChecks,
      findings: assessed.findings,
    });

    // Trigger webhook alert notifications if Critical or High severity issues exist
    const completedScan = getScanById(scanId);
    if (completedScan && (completedScan.criticalCount > 0 || completedScan.highCount > 0)) {
      const savedFindings = getFindingsForScan(scanId);
      await triggerSeverityWebhooksForScan(completedScan, savedFindings);
    }
  } catch (err) {
    const durationMs = Date.now() - startedAt;
    const message = err instanceof Error ? err.message : 'Unexpected error occurred during scan.';
    for (const s of stageLog) {
      if (s.status === 'running') {
        s.status = 'error';
        s.message = message;
        s.timestamp = new Date().toISOString();
      } else if (s.status === 'pending') {
        s.status = 'skipped';
        s.message = 'Skipped due to earlier error';
        s.timestamp = new Date().toISOString();
      }
    }
    failScanRecord(scanId, message, durationMs, stageLog);
  }
}
