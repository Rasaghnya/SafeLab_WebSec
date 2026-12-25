import {
  collection,
  deleteDoc,
  doc,
  getDoc,
  getDocs,
  limit,
  query,
  serverTimestamp,
  Timestamp,
  updateDoc,
  where,
  writeBatch,
  setDoc,
} from 'firebase/firestore';
import { auth, db, handleFirestoreError, OperationType } from '../lib/firebase.ts';
import type {
  DashboardStats,
  FindingRecord,
  ScanRecord,
  ScanScheduleRecord,
  ScanType,
  ScheduleFrequency,
  StatelessScanPayload,
  TrendPoint,
  WebhookDeliveryRecord,
  WebhookRecord,
} from '../types.ts';

function requireUid(): string {
  const uid = auth.currentUser?.uid;
  if (!uid) {
    throw new Error('Authentication required. Please sign in with Google.');
  }
  return uid;
}

function toIso(value: unknown): string {
  if (value instanceof Timestamp) return value.toDate().toISOString();
  if (typeof value === 'string') return value;
  return new Date().toISOString();
}

function toIsoOrNull(value: unknown): string | null {
  if (value === null || value === undefined) return null;
  if (value instanceof Timestamp) return value.toDate().toISOString();
  if (typeof value === 'string') return value;
  return null;
}

function makeDocId(prefix: string): string {
  const rand = crypto.randomUUID().replace(/-/g, '').slice(0, 10).toUpperCase();
  return `${prefix}-${rand}`;
}

export function computeNextRunUtc(
  frequency: ScheduleFrequency,
  runHourUtc: number,
  dayOfWeek: number | null,
  fromDate: Date = new Date()
): Date {
  const safeHour = Math.min(23, Math.max(0, Math.floor(runHourUtc)));
  const candidate = new Date(
    Date.UTC(
      fromDate.getUTCFullYear(),
      fromDate.getUTCMonth(),
      fromDate.getUTCDate(),
      safeHour,
      0,
      0,
      0
    )
  );
  if (frequency === 'daily') {
    if (candidate.getTime() <= fromDate.getTime()) {
      candidate.setUTCDate(candidate.getUTCDate() + 1);
    }
    return candidate;
  }
  const targetDay =
    dayOfWeek !== null && Number.isInteger(dayOfWeek) && dayOfWeek >= 0 && dayOfWeek <= 6
      ? dayOfWeek
      : 1;
  let delta = (targetDay - candidate.getUTCDay() + 7) % 7;
  if (delta === 0 && candidate.getTime() <= fromDate.getTime()) {
    delta = 7;
  }
  candidate.setUTCDate(candidate.getUTCDate() + delta);
  return candidate;
}

function mapScanDoc(id: string, data: Record<string, unknown>): ScanRecord {
  return {
    id,
    ownerId: String(data.ownerId ?? ''),
    targetUrl: String(data.targetUrl ?? ''),
    normalizedUrl: String(data.normalizedUrl ?? data.targetUrl ?? ''),
    scanType: (data.scanType as ScanType) ?? 'complete',
    status: data.status === 'failed' ? 'failed' : 'completed',
    allowLocalLab: Boolean(data.allowLocalLab),
    authorized: Boolean(data.authorized),
    requestTimeoutMs: Number(data.requestTimeoutMs ?? 6000),
    followRedirects: Boolean(data.followRedirects),
    httpStatusCode: data.httpStatusCode === null || data.httpStatusCode === undefined ? null : Number(data.httpStatusCode),
    finalUrl: typeof data.finalUrl === 'string' ? data.finalUrl : null,
    redirectCount: Number(data.redirectCount ?? 0),
    serverBanner: typeof data.serverBanner === 'string' ? data.serverBanner : null,
    responseTimeMs: data.responseTimeMs === null || data.responseTimeMs === undefined ? null : Number(data.responseTimeMs),
    durationMs: Number(data.durationMs ?? 0),
    securityScore: data.securityScore === null || data.securityScore === undefined ? null : Number(data.securityScore),
    assessmentBand: typeof data.assessmentBand === 'string' ? data.assessmentBand : null,
    assessmentSummary: typeof data.assessmentSummary === 'string' ? data.assessmentSummary : null,
    errorMessage: typeof data.errorMessage === 'string' ? data.errorMessage : null,
    totalFindings: Number(data.totalFindings ?? 0),
    criticalCount: Number(data.criticalCount ?? 0),
    highCount: Number(data.highCount ?? 0),
    mediumCount: Number(data.mediumCount ?? 0),
    lowCount: Number(data.lowCount ?? 0),
    infoCount: Number(data.infoCount ?? 0),
    moduleChecks: Array.isArray(data.moduleChecks) ? data.moduleChecks : [],
    createdAt: toIso(data.createdAt),
    completedAt: toIso(data.completedAt),
  };
}

function mapFindingDoc(id: string, data: Record<string, unknown>): FindingRecord {
  return {
    id,
    ownerId: String(data.ownerId ?? ''),
    scanId: String(data.scanId ?? ''),
    checkKey: String(data.checkKey ?? ''),
    module: String(data.module ?? ''),
    title: String(data.title ?? ''),
    severity: (data.severity as FindingRecord['severity']) ?? 'Informational',
    status: data.status === 'pass' ? 'pass' : 'issue',
    description: String(data.description ?? ''),
    evidence: String(data.evidence ?? ''),
    potentialImpact: String(data.potentialImpact ?? ''),
    recommendedRemediation: String(data.recommendedRemediation ?? ''),
    technicalExplanation: String(data.technicalExplanation ?? ''),
    whyItMatters: String(data.whyItMatters ?? ''),
    secureConfigExample: String(data.secureConfigExample ?? ''),
    secureConfigLang: String(data.secureConfigLang ?? 'text'),
    referenceUrl: typeof data.referenceUrl === 'string' ? data.referenceUrl : undefined,
    scoreDeduction: Number(data.scoreDeduction ?? 0),
    createdAt: toIso(data.createdAt),
  };
}

function mapScheduleDoc(id: string, data: Record<string, unknown>): ScanScheduleRecord {
  return {
    id,
    ownerId: String(data.ownerId ?? ''),
    name: String(data.name ?? ''),
    targetUrl: String(data.targetUrl ?? ''),
    scanType: (data.scanType as ScanType) ?? 'complete',
    frequency: data.frequency === 'weekly' ? 'weekly' : 'daily',
    runHourUtc: Number(data.runHourUtc ?? 2),
    dayOfWeek: data.dayOfWeek === null || data.dayOfWeek === undefined ? null : Number(data.dayOfWeek),
    allowLocalLab: Boolean(data.allowLocalLab),
    authorized: Boolean(data.authorized),
    requestTimeoutMs: Number(data.requestTimeoutMs ?? 6000),
    followRedirects: Boolean(data.followRedirects),
    enabled: Boolean(data.enabled),
    lastRunAt: toIsoOrNull(data.lastRunAt),
    lastScanId: typeof data.lastScanId === 'string' ? data.lastScanId : null,
    nextRunAt: toIso(data.nextRunAt),
    createdAt: toIso(data.createdAt),
    updatedAt: toIso(data.updatedAt),
  };
}

function mapWebhookDoc(id: string, data: Record<string, unknown>): WebhookRecord {
  return {
    id,
    ownerId: String(data.ownerId ?? ''),
    name: String(data.name ?? ''),
    url: String(data.url ?? ''),
    minSeverity: data.minSeverity === 'Critical' ? 'Critical' : 'High',
    enabled: Boolean(data.enabled),
    allowLocalLab: Boolean(data.allowLocalLab),
    hmacSigned: Boolean(data.hmacSigned),
    lastTriggeredAt: toIsoOrNull(data.lastTriggeredAt),
    lastStatusCode: data.lastStatusCode === null || data.lastStatusCode === undefined ? null : Number(data.lastStatusCode),
    createdAt: toIso(data.createdAt),
    updatedAt: toIso(data.updatedAt),
  };
}

function mapDeliveryDoc(id: string, data: Record<string, unknown>): WebhookDeliveryRecord {
  return {
    id,
    ownerId: String(data.ownerId ?? ''),
    webhookId: String(data.webhookId ?? ''),
    webhookName: String(data.webhookName ?? ''),
    scanId: typeof data.scanId === 'string' ? data.scanId : null,
    eventType: data.eventType === 'webhook.test' ? 'webhook.test' : 'scan.severity_alert',
    triggerReason: String(data.triggerReason ?? ''),
    status: data.status === 'delivered' ? 'delivered' : 'failed',
    responseStatus: data.responseStatus === null || data.responseStatus === undefined ? null : Number(data.responseStatus),
    durationMs: data.durationMs === null || data.durationMs === undefined ? null : Number(data.durationMs),
    errorMessage: typeof data.errorMessage === 'string' ? data.errorMessage : null,
    payloadPreview: String(data.payloadPreview ?? ''),
    createdAt: toIso(data.createdAt),
  };
}

export const firestoreService = {
  // ── Scans + Findings (Atomic WriteBatch) ──────────────────────────────────
  async saveScanResult(result: StatelessScanPayload): Promise<ScanRecord> {
    const uid = requireUid();
    const scanId = result.id.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 128);
    const scanRef = doc(db, 'scans', scanId);
    const path = `scans/${scanId}`;

    const scanDocData: Record<string, unknown> = {
      ownerId: uid,
      targetUrl: result.targetUrl.slice(0, 2048),
      normalizedUrl: result.normalizedUrl.slice(0, 2048),
      scanType: result.scanType,
      status: result.status,
      allowLocalLab: result.allowLocalLab,
      authorized: true,
      requestTimeoutMs: Math.min(10000, Math.max(2000, Math.round(result.requestTimeoutMs))),
      followRedirects: result.followRedirects,
      httpStatusCode: result.httpStatusCode,
      finalUrl: result.finalUrl ? result.finalUrl.slice(0, 2048) : null,
      redirectCount: Math.min(20, Math.max(0, result.redirectCount)),
      serverBanner: result.serverBanner ? result.serverBanner.slice(0, 200) : null,
      responseTimeMs: result.responseTimeMs,
      durationMs: Math.min(300000, Math.max(0, Math.round(result.durationMs))),
      securityScore: result.securityScore,
      assessmentBand: result.assessmentBand ? result.assessmentBand.slice(0, 64) : null,
      assessmentSummary: result.assessmentSummary ? result.assessmentSummary.slice(0, 600) : null,
      errorMessage: result.errorMessage ? result.errorMessage.slice(0, 1000) : null,
      totalFindings: result.totalFindings,
      criticalCount: result.criticalCount,
      highCount: result.highCount,
      mediumCount: result.mediumCount,
      lowCount: result.lowCount,
      infoCount: result.infoCount,
      moduleChecks: result.moduleChecks.slice(0, 40).map((c) => ({
        module: String(c.module).slice(0, 80),
        name: String(c.name).slice(0, 120),
        outcome: c.outcome,
        summary: String(c.summary).slice(0, 240),
      })),
      createdAt: serverTimestamp(),
      completedAt: serverTimestamp(),
    };

    try {
      const batch = writeBatch(db);
      batch.set(scanRef, scanDocData);

      for (const f of result.findings.slice(0, 80)) {
        const safeFindingId = f.id.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 128);
        const findingRef = doc(db, 'scans', scanId, 'findings', safeFindingId);
        const findingPayload: Record<string, unknown> = {
          ownerId: uid,
          scanId,
          checkKey: f.checkKey.slice(0, 128),
          module: f.module.slice(0, 80),
          title: f.title.slice(0, 200),
          severity: f.severity,
          status: f.status,
          description: f.description.slice(0, 2000),
          evidence: f.evidence.slice(0, 2000),
          potentialImpact: f.potentialImpact.slice(0, 2000),
          recommendedRemediation: f.recommendedRemediation.slice(0, 2000),
          technicalExplanation: f.technicalExplanation.slice(0, 2000),
          whyItMatters: f.whyItMatters.slice(0, 2000),
          secureConfigExample: f.secureConfigExample.slice(0, 2000),
          secureConfigLang: f.secureConfigLang.slice(0, 32),
          scoreDeduction: f.scoreDeduction,
          createdAt: serverTimestamp(),
        };
        if (f.referenceUrl) {
          findingPayload.referenceUrl = f.referenceUrl.slice(0, 500);
        }
        batch.set(findingRef, findingPayload);
      }

      await batch.commit();
      return {
        ...mapScanDoc(scanId, {
          ...scanDocData,
          createdAt: new Date().toISOString(),
          completedAt: new Date().toISOString(),
        }),
      };
    } catch (err) {
      handleFirestoreError(err, OperationType.WRITE, path);
    }
  },

  async listScans(maxItems = 100): Promise<ScanRecord[]> {
    const uid = requireUid();
    const path = 'scans';
    try {
      const q = query(
        collection(db, path),
        where('ownerId', '==', uid),
        limit(Math.min(200, Math.max(1, maxItems)))
      );
      const snap = await getDocs(q);
      const scans = snap.docs.map((d) => mapScanDoc(d.id, d.data() as Record<string, unknown>));
      scans.sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
      return scans;
    } catch (err) {
      handleFirestoreError(err, OperationType.LIST, path);
    }
  },

  async getScanWithFindings(scanId: string): Promise<{ scan: ScanRecord; findings: FindingRecord[] } | null> {
    const uid = requireUid();
    const scanPath = `scans/${scanId}`;
    const findingsPath = `scans/${scanId}/findings`;
    try {
      const scanSnap = await getDoc(doc(db, 'scans', scanId));
      if (!scanSnap.exists()) return null;
      const scan = mapScanDoc(scanSnap.id, scanSnap.data() as Record<string, unknown>);

      const fq = query(
        collection(db, findingsPath),
        where('ownerId', '==', uid),
        limit(120)
      );
      const fSnap = await getDocs(fq);
      const severityRank: Record<string, number> = {
        Critical: 0,
        High: 1,
        Medium: 2,
        Low: 3,
        Informational: 4,
      };
      const findings = fSnap.docs
        .map((d) => mapFindingDoc(d.id, d.data() as Record<string, unknown>))
        .sort((a, b) => {
          if (a.status !== b.status) return a.status === 'issue' ? -1 : 1;
          return (severityRank[a.severity] ?? 5) - (severityRank[b.severity] ?? 5);
        });

      return { scan, findings };
    } catch (err) {
      handleFirestoreError(err, OperationType.GET, scanPath);
    }
  },

  async getFinding(scanId: string, findingId: string): Promise<{ scan: ScanRecord; finding: FindingRecord } | null> {
    const path = `scans/${scanId}/findings/${findingId}`;
    try {
      const [scanSnap, findingSnap] = await Promise.all([
        getDoc(doc(db, 'scans', scanId)),
        getDoc(doc(db, 'scans', scanId, 'findings', findingId)),
      ]);
      if (!scanSnap.exists() || !findingSnap.exists()) return null;
      return {
        scan: mapScanDoc(scanSnap.id, scanSnap.data() as Record<string, unknown>),
        finding: mapFindingDoc(findingSnap.id, findingSnap.data() as Record<string, unknown>),
      };
    } catch (err) {
      handleFirestoreError(err, OperationType.GET, path);
    }
  },

  async deleteScan(scanId: string): Promise<void> {
    const uid = requireUid();
    const scanPath = `scans/${scanId}`;
    try {
      const fq = query(
        collection(db, 'scans', scanId, 'findings'),
        where('ownerId', '==', uid),
        limit(120)
      );
      const fSnap = await getDocs(fq);
      const batch = writeBatch(db);
      for (const d of fSnap.docs) {
        batch.delete(d.ref);
      }
      batch.delete(doc(db, 'scans', scanId));
      await batch.commit();
    } catch (err) {
      handleFirestoreError(err, OperationType.DELETE, scanPath);
    }
  },

  // ── Dashboard Stats Aggregation ───────────────────────────────────────────
  async getDashboardStats(): Promise<DashboardStats> {
    const [scans, schedules, webhooks] = await Promise.all([
      this.listScans(100),
      this.listSchedules(),
      this.listWebhooks(),
    ]);

    const completed = scans.filter((s) => s.status === 'completed');
    const failed = scans.filter((s) => s.status === 'failed');

    let critical = 0;
    let high = 0;
    let medium = 0;
    let low = 0;
    let info = 0;
    let scoreSum = 0;
    let scoreCount = 0;

    for (const s of completed) {
      critical += s.criticalCount;
      high += s.highCount;
      medium += s.mediumCount;
      low += s.lowCount;
      info += s.infoCount;
      if (s.securityScore !== null) {
        scoreSum += s.securityScore;
        scoreCount++;
      }
    }

    const trendSeries: TrendPoint[] = completed
      .filter((s) => s.securityScore !== null)
      .slice(0, 14)
      .reverse()
      .map((s) => {
        const d = new Date(s.completedAt);
        const dateLabel = Number.isNaN(d.getTime())
          ? s.completedAt.slice(5, 10)
          : d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
        let targetHost = s.targetUrl;
        try {
          targetHost = new URL(s.targetUrl).hostname;
        } catch {
          // Keep original
        }
        return {
          scanId: s.id,
          dateLabel,
          targetHost,
          score: s.securityScore ?? 0,
          highRiskCount: s.criticalCount + s.highCount,
          mediumLowCount: s.mediumCount + s.lowCount,
          totalFindings: s.totalFindings,
        };
      });

    return {
      totalScans: scans.length,
      successfulScans: completed.length,
      failedScans: failed.length,
      totalFindings: critical + high + medium + low + info,
      averageScore: scoreCount > 0 ? Math.round(scoreSum / scoreCount) : null,
      activeWebhookCount: webhooks.filter((w) => w.enabled).length,
      activeScheduleCount: schedules.filter((s) => s.enabled).length,
      severityDistribution: [
        { severity: 'Critical', count: critical },
        { severity: 'High', count: high },
        { severity: 'Medium', count: medium },
        { severity: 'Low', count: low },
        { severity: 'Informational', count: info },
      ],
      trendSeries,
      recentScans: scans.slice(0, 6),
      latestScan: completed[0] ?? null,
    };
  },

  // ── Schedules ─────────────────────────────────────────────────────────────
  async listSchedules(): Promise<ScanScheduleRecord[]> {
    const uid = requireUid();
    const path = 'schedules';
    try {
      const q = query(collection(db, path), where('ownerId', '==', uid), limit(50));
      const snap = await getDocs(q);
      const list = snap.docs.map((d) => mapScheduleDoc(d.id, d.data() as Record<string, unknown>));
      list.sort((a, b) => Date.parse(a.nextRunAt) - Date.parse(b.nextRunAt));
      return list;
    } catch (err) {
      handleFirestoreError(err, OperationType.LIST, path);
    }
  },

  async createSchedule(input: {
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
  }): Promise<ScanScheduleRecord> {
    const uid = requireUid();
    const id = makeDocId('SCH');
    const path = `schedules/${id}`;
    const nextRunDate = computeNextRunUtc(input.frequency, input.runHourUtc, input.dayOfWeek);

    const payload: Record<string, unknown> = {
      ownerId: uid,
      name: input.name.trim().slice(0, 80),
      targetUrl: input.targetUrl.trim().slice(0, 2048),
      scanType: input.scanType,
      frequency: input.frequency,
      runHourUtc: Math.min(23, Math.max(0, Math.floor(input.runHourUtc))),
      allowLocalLab: input.allowLocalLab,
      authorized: true,
      requestTimeoutMs: Math.min(10000, Math.max(2000, Math.round(input.requestTimeoutMs))),
      followRedirects: input.followRedirects,
      enabled: true,
      nextRunAt: Timestamp.fromDate(nextRunDate),
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    };
    if (input.frequency === 'weekly' && input.dayOfWeek !== null) {
      payload.dayOfWeek = Math.min(6, Math.max(0, Math.floor(input.dayOfWeek)));
    }

    try {
      await setDoc(doc(db, 'schedules', id), payload);
      return mapScheduleDoc(id, {
        ...payload,
        nextRunAt: nextRunDate.toISOString(),
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      });
    } catch (err) {
      handleFirestoreError(err, OperationType.CREATE, path);
    }
  },

  async toggleSchedule(schedule: ScanScheduleRecord): Promise<void> {
    const path = `schedules/${schedule.id}`;
    const nextRunDate = computeNextRunUtc(
      schedule.frequency,
      schedule.runHourUtc,
      schedule.dayOfWeek
    );
    try {
      await updateDoc(doc(db, 'schedules', schedule.id), {
        enabled: !schedule.enabled,
        nextRunAt: Timestamp.fromDate(nextRunDate),
        updatedAt: serverTimestamp(),
      });
    } catch (err) {
      handleFirestoreError(err, OperationType.UPDATE, path);
    }
  },

  async markScheduleExecuted(schedule: ScanScheduleRecord, lastScanId: string): Promise<void> {
    const path = `schedules/${schedule.id}`;
    const now = new Date();
    const nextRunDate = computeNextRunUtc(
      schedule.frequency,
      schedule.runHourUtc,
      schedule.dayOfWeek,
      now
    );
    try {
      await updateDoc(doc(db, 'schedules', schedule.id), {
        lastRunAt: Timestamp.fromDate(now),
        lastScanId: lastScanId.slice(0, 128),
        nextRunAt: Timestamp.fromDate(nextRunDate),
        updatedAt: serverTimestamp(),
      });
    } catch (err) {
      handleFirestoreError(err, OperationType.UPDATE, path);
    }
  },

  async deleteSchedule(id: string): Promise<void> {
    const path = `schedules/${id}`;
    try {
      await deleteDoc(doc(db, 'schedules', id));
    } catch (err) {
      handleFirestoreError(err, OperationType.DELETE, path);
    }
  },

  // ── Webhooks & Delivery Logs ──────────────────────────────────────────────
  async listWebhooks(): Promise<WebhookRecord[]> {
    const uid = requireUid();
    const path = 'webhooks';
    try {
      const q = query(collection(db, path), where('ownerId', '==', uid), limit(50));
      const snap = await getDocs(q);
      const list = snap.docs.map((d) => mapWebhookDoc(d.id, d.data() as Record<string, unknown>));
      list.sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
      return list;
    } catch (err) {
      handleFirestoreError(err, OperationType.LIST, path);
    }
  },

  async listWebhookDeliveries(maxItems = 50): Promise<WebhookDeliveryRecord[]> {
    const uid = requireUid();
    const path = 'webhook_deliveries';
    try {
      const q = query(collection(db, path), where('ownerId', '==', uid), limit(maxItems));
      const snap = await getDocs(q);
      const list = snap.docs.map((d) => mapDeliveryDoc(d.id, d.data() as Record<string, unknown>));
      list.sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
      return list;
    } catch (err) {
      handleFirestoreError(err, OperationType.LIST, path);
    }
  },

  async createWebhook(input: {
    name: string;
    url: string;
    minSeverity: 'Critical' | 'High';
    allowLocalLab: boolean;
    hmacSigned: boolean;
  }): Promise<WebhookRecord> {
    const uid = requireUid();
    const id = makeDocId('WH');
    const path = `webhooks/${id}`;
    const payload = {
      ownerId: uid,
      name: input.name.trim().slice(0, 80),
      url: input.url.trim().slice(0, 2048),
      minSeverity: input.minSeverity,
      enabled: true,
      allowLocalLab: input.allowLocalLab,
      hmacSigned: input.hmacSigned,
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    };
    try {
      await setDoc(doc(db, 'webhooks', id), payload);
      return mapWebhookDoc(id, {
        ...payload,
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      });
    } catch (err) {
      handleFirestoreError(err, OperationType.CREATE, path);
    }
  },

  async toggleWebhook(hook: WebhookRecord): Promise<void> {
    const path = `webhooks/${hook.id}`;
    try {
      await updateDoc(doc(db, 'webhooks', hook.id), {
        enabled: !hook.enabled,
        updatedAt: serverTimestamp(),
      });
    } catch (err) {
      handleFirestoreError(err, OperationType.UPDATE, path);
    }
  },

  async deleteWebhook(id: string): Promise<void> {
    const path = `webhooks/${id}`;
    try {
      await deleteDoc(doc(db, 'webhooks', id));
    } catch (err) {
      handleFirestoreError(err, OperationType.DELETE, path);
    }
  },

  async recordWebhookDelivery(input: {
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
  }): Promise<void> {
    const uid = requireUid();
    const deliveryId = makeDocId('DLV');
    const deliveryRef = doc(db, 'webhook_deliveries', deliveryId);
    const webhookRef = doc(db, 'webhooks', input.webhookId);

    const deliveryPayload: Record<string, unknown> = {
      ownerId: uid,
      webhookId: input.webhookId,
      webhookName: input.webhookName.slice(0, 80),
      eventType: input.eventType,
      triggerReason: input.triggerReason.slice(0, 200),
      status: input.status,
      payloadPreview: input.payloadPreview.slice(0, 4000),
      createdAt: serverTimestamp(),
    };
    if (input.scanId) deliveryPayload.scanId = input.scanId.slice(0, 128);
    if (input.responseStatus !== null) deliveryPayload.responseStatus = input.responseStatus;
    if (input.durationMs !== null) deliveryPayload.durationMs = input.durationMs;
    if (input.errorMessage) deliveryPayload.errorMessage = input.errorMessage.slice(0, 500);

    try {
      const batch = writeBatch(db);
      batch.set(deliveryRef, deliveryPayload);
      batch.update(webhookRef, {
        lastTriggeredAt: serverTimestamp(),
        lastStatusCode: input.responseStatus,
        updatedAt: serverTimestamp(),
      });
      await batch.commit();
    } catch (err) {
      handleFirestoreError(err, OperationType.WRITE, `webhook_deliveries/${deliveryId}`);
    }
  },
};
