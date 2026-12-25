import crypto from 'node:crypto';
import {
  safeFetchUrl,
  sanitizeHeaderDisplay,
  validateAndResolveTarget,
  type SafeHttpResponse,
} from '../safety.ts';
import type { FindingInput, ModuleCheckItem, ScanType, Severity } from '../types.ts';
import { runCookieScanner } from './cookieScanner.ts';
import { runDirectoryScanner } from './directoryScanner.ts';
import { runHeaderScanner } from './headerScanner.ts';
import { runMisconfigurationScanner } from './misconfigurationScanner.ts';
import { runTlsScanner } from './tlsScanner.ts';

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

export interface StatelessScanFinding extends FindingInput {
  id: string;
  scoreDeduction: number;
}

export interface StatelessScanResult {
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
  findings: StatelessScanFinding[];
}

export async function executeStatelessScan(params: {
  targetUrl: string;
  scanType: ScanType;
  allowLocalLab: boolean;
  authorized: boolean;
  requestTimeoutMs: number;
  followRedirects: boolean;
}): Promise<StatelessScanResult> {
  const preValidated = await validateAndResolveTarget(params.targetUrl, params.allowLocalLab);
  const scanId = `SL-${new Date().toISOString().slice(0, 10).replace(/-/g, '')}-${crypto.randomUUID().slice(0, 6).toUpperCase()}`;
  const startedAt = Date.now();
  const collectedFindings: FindingInput[] = [];
  const collectedChecks: ModuleCheckItem[] = [];

  try {
    const response: SafeHttpResponse = await safeFetchUrl(params.targetUrl, {
      allowLocalLab: params.allowLocalLab,
      timeoutMs: params.requestTimeoutMs,
      followRedirects: params.followRedirects,
      method: 'GET',
    });

    const finalValidated = await validateAndResolveTarget(response.url, params.allowLocalLab);

    if (params.scanType === 'headers' || params.scanType === 'complete') {
      const res = runHeaderScanner(response);
      collectedFindings.push(...res.findings);
      collectedChecks.push(...res.checks);
    }

    if (params.scanType === 'cookies' || params.scanType === 'complete') {
      const res = runCookieScanner(response);
      collectedFindings.push(...res.findings);
      collectedChecks.push(...res.checks);
    }

    if (params.scanType === 'tls' || params.scanType === 'complete') {
      const res = await runTlsScanner(finalValidated, params.requestTimeoutMs);
      collectedFindings.push(...res.findings);
      collectedChecks.push(...res.checks);
    }

    if (params.scanType === 'directories' || params.scanType === 'complete') {
      const res = await runDirectoryScanner(response.url, {
        allowLocalLab: params.allowLocalLab,
        timeoutMs: params.requestTimeoutMs,
      });
      collectedFindings.push(...res.findings);
      collectedChecks.push(...res.checks);
    }

    if (params.scanType === 'misconfigurations' || params.scanType === 'complete') {
      const res = await runMisconfigurationScanner(response, {
        allowLocalLab: params.allowLocalLab,
        timeoutMs: params.requestTimeoutMs,
      });
      collectedFindings.push(...res.findings);
      collectedChecks.push(...res.checks);
    }

    // Deduplicate and score using documented rules
    const seen = new Map<string, FindingInput>();
    for (const item of collectedFindings) {
      if (!seen.has(item.checkKey)) seen.set(item.checkKey, item);
    }

    let totalDeduction = 0;
    let criticalCount = 0;
    let highCount = 0;
    let mediumCount = 0;
    let lowCount = 0;
    let infoCount = 0;
    const finalized: StatelessScanFinding[] = [];
    let idx = 1;

    for (const item of seen.values()) {
      const deduction = item.status === 'issue' ? SEVERITY_DEDUCTIONS[item.severity] : 0;
      totalDeduction += deduction;
      if (item.status === 'issue') {
        if (item.severity === 'Critical') criticalCount++;
        else if (item.severity === 'High') highCount++;
        else if (item.severity === 'Medium') mediumCount++;
        else if (item.severity === 'Low') lowCount++;
        else infoCount++;
      }
      finalized.push({
        ...item,
        id: `F-${String(idx++).padStart(3, '0')}`,
        scoreDeduction: deduction,
      });
    }

    const score = Math.max(0, Math.min(100, 100 - totalDeduction));
    const { band, summary } = classifyScoreBand(score);
    const serverBanner = sanitizeHeaderDisplay(response.headers['server']).trim().slice(0, 200) || null;

    return {
      id: scanId,
      targetUrl: params.targetUrl.trim().slice(0, 2048),
      normalizedUrl: preValidated.normalizedUrl.slice(0, 2048),
      scanType: params.scanType,
      status: 'completed',
      allowLocalLab: params.allowLocalLab,
      authorized: true,
      requestTimeoutMs: params.requestTimeoutMs,
      followRedirects: params.followRedirects,
      httpStatusCode: response.statusCode,
      finalUrl: response.url.slice(0, 2048),
      redirectCount: Math.min(20, response.redirectCount),
      serverBanner,
      responseTimeMs: response.responseTimeMs,
      durationMs: Date.now() - startedAt,
      securityScore: score,
      assessmentBand: band,
      assessmentSummary: summary,
      errorMessage: null,
      totalFindings: criticalCount + highCount + mediumCount + lowCount + infoCount,
      criticalCount,
      highCount,
      mediumCount,
      lowCount,
      infoCount,
      moduleChecks: collectedChecks.slice(0, 40),
      findings: finalized.slice(0, 100),
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Unexpected error occurred during scan.';
    return {
      id: scanId,
      targetUrl: params.targetUrl.trim().slice(0, 2048),
      normalizedUrl: preValidated.normalizedUrl.slice(0, 2048),
      scanType: params.scanType,
      status: 'failed',
      allowLocalLab: params.allowLocalLab,
      authorized: true,
      requestTimeoutMs: params.requestTimeoutMs,
      followRedirects: params.followRedirects,
      httpStatusCode: null,
      finalUrl: null,
      redirectCount: 0,
      serverBanner: null,
      responseTimeMs: null,
      durationMs: Date.now() - startedAt,
      securityScore: null,
      assessmentBand: null,
      assessmentSummary: null,
      errorMessage: message.slice(0, 1000),
      totalFindings: 0,
      criticalCount: 0,
      highCount: 0,
      mediumCount: 0,
      lowCount: 0,
      infoCount: 0,
      moduleChecks: collectedChecks.slice(0, 40),
      findings: [],
    };
  }
}
