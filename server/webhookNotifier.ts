import crypto from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { db } from './db.ts';
import { validateAndResolveTarget, USER_AGENT } from './safety.ts';
import type { FindingRecord, ScanRecord, Severity } from './types.ts';

export type WebhookMinSeverity = 'Critical' | 'High';

export interface WebhookRecord {
  id: string;
  name: string;
  url: string;
  hasSecret: boolean;
  minSeverity: WebhookMinSeverity;
  enabled: boolean;
  allowLocalLab: boolean;
  lastTriggeredAt: string | null;
  lastStatusCode: number | null;
  createdAt: string;
}

export interface WebhookInternalRow extends WebhookRecord {
  signingSecret: string | null;
}

export interface WebhookDeliveryRecord {
  id: number;
  webhookId: string;
  webhookName: string;
  scanId: string | null;
  eventType: string;
  triggerReason: string;
  status: 'delivered' | 'failed';
  responseStatus: number | null;
  durationMs: number | null;
  errorMessage: string | null;
  payloadPreview: string;
  createdAt: string;
}

export interface AlertPayload {
  event: 'scan.severity_alert' | 'webhook.test';
  application: 'SafeLab';
  timestamp: string;
  triggerThreshold: WebhookMinSeverity;
  summary: string;
  scan?: {
    id: string;
    targetUrl: string;
    scanType: string;
    securityScore: number | null;
    assessmentBand: string | null;
    completedAt: string | null;
    severityCounts: {
      critical: number;
      high: number;
      medium: number;
      low: number;
      informational: number;
    };
  };
  flaggedFindings: {
    title: string;
    severity: Severity;
    module: string;
  }[];
}

function mapWebhookRow(row: Record<string, unknown>, includeSecret = false): WebhookInternalRow {
  return {
    id: String(row.id),
    name: String(row.name),
    url: String(row.url),
    hasSecret: typeof row.signing_secret === 'string' && row.signing_secret.length > 0,
    signingSecret: includeSecret && typeof row.signing_secret === 'string' ? row.signing_secret : null,
    minSeverity: row.min_severity === 'Critical' ? 'Critical' : 'High',
    enabled: Number(row.enabled) === 1,
    allowLocalLab: Number(row.allow_local_lab) === 1,
    lastTriggeredAt: row.last_triggered_at === null ? null : String(row.last_triggered_at),
    lastStatusCode: row.last_status_code === null ? null : Number(row.last_status_code),
    createdAt: String(row.created_at),
  };
}

function toPublicWebhook(row: WebhookInternalRow): WebhookRecord {
  const { signingSecret: _omitted, ...publicView } = row;
  void _omitted;
  return publicView;
}

export function listWebhooks(): WebhookRecord[] {
  const rows = db
    .prepare('SELECT * FROM webhooks ORDER BY created_at DESC')
    .all() as Record<string, unknown>[];
  return rows.map((r) => toPublicWebhook(mapWebhookRow(r, false)));
}

export function getWebhookById(id: string): WebhookRecord | null {
  const row = db
    .prepare('SELECT * FROM webhooks WHERE id = ?')
    .get(id) as Record<string, unknown> | undefined;
  return row ? toPublicWebhook(mapWebhookRow(row, false)) : null;
}

function getWebhookInternalById(id: string): WebhookInternalRow | null {
  const row = db
    .prepare('SELECT * FROM webhooks WHERE id = ?')
    .get(id) as Record<string, unknown> | undefined;
  return row ? mapWebhookRow(row, true) : null;
}

export function createWebhook(params: {
  name: string;
  url: string;
  signingSecret?: string | null;
  minSeverity: WebhookMinSeverity;
  allowLocalLab: boolean;
}): WebhookRecord {
  const id = `wh-${crypto.randomUUID().slice(0, 8)}`;
  const now = new Date().toISOString();
  const secretValue =
    params.signingSecret && params.signingSecret.trim().length > 0
      ? params.signingSecret.trim()
      : null;

  db.prepare(`
    INSERT INTO webhooks (
      id, name, url, signing_secret, min_severity, enabled, allow_local_lab, created_at
    ) VALUES (?, ?, ?, ?, ?, 1, ?, ?)
  `).run(
    id,
    params.name.trim(),
    params.url.trim(),
    secretValue,
    params.minSeverity,
    params.allowLocalLab ? 1 : 0,
    now
  );

  return getWebhookById(id)!;
}

export function updateWebhook(
  id: string,
  patch: {
    enabled?: boolean;
    minSeverity?: WebhookMinSeverity;
    name?: string;
    allowLocalLab?: boolean;
  }
): WebhookRecord | null {
  const existing = getWebhookInternalById(id);
  if (!existing) return null;

  const nextName = patch.name !== undefined ? patch.name.trim() : existing.name;
  const nextMinSeverity = patch.minSeverity ?? existing.minSeverity;
  const nextEnabled = patch.enabled !== undefined ? (patch.enabled ? 1 : 0) : existing.enabled ? 1 : 0;
  const nextAllowLocal =
    patch.allowLocalLab !== undefined ? (patch.allowLocalLab ? 1 : 0) : existing.allowLocalLab ? 1 : 0;

  db.prepare(`
    UPDATE webhooks
    SET name = ?, min_severity = ?, enabled = ?, allow_local_lab = ?
    WHERE id = ?
  `).run(nextName, nextMinSeverity, nextEnabled, nextAllowLocal, id);

  return getWebhookById(id);
}

export function deleteWebhook(id: string): boolean {
  const result = db.prepare('DELETE FROM webhooks WHERE id = ?').run(id);
  return Number(result.changes) > 0;
}

export function listWebhookDeliveries(limit = 50): WebhookDeliveryRecord[] {
  const safeLimit = Math.min(200, Math.max(1, limit));
  const rows = db.prepare(`
    SELECT
      d.id,
      d.webhook_id,
      COALESCE(w.name, 'Deleted Webhook') AS webhook_name,
      d.scan_id,
      d.event_type,
      d.trigger_reason,
      d.status,
      d.response_status,
      d.duration_ms,
      d.error_message,
      d.payload_preview,
      d.created_at
    FROM webhook_deliveries d
    LEFT JOIN webhooks w ON w.id = d.webhook_id
    ORDER BY d.created_at DESC, d.id DESC
    LIMIT ?
  `).all(safeLimit) as Record<string, unknown>[];

  return rows.map((r) => ({
    id: Number(r.id),
    webhookId: String(r.webhook_id),
    webhookName: String(r.webhook_name),
    scanId: r.scan_id === null ? null : String(r.scan_id),
    eventType: String(r.event_type),
    triggerReason: String(r.trigger_reason),
    status: r.status === 'delivered' ? 'delivered' : 'failed',
    responseStatus: r.response_status === null ? null : Number(r.response_status),
    durationMs: r.duration_ms === null ? null : Number(r.duration_ms),
    errorMessage: r.error_message === null ? null : String(r.error_message),
    payloadPreview: String(r.payload_preview),
    createdAt: String(r.created_at),
  }));
}

function signPayload(body: string, secret: string): string {
  const digest = crypto.createHmac('sha256', secret).update(body, 'utf8').digest('hex');
  return `sha256=${digest}`;
}

async function sendSignedWebhookPost(
  webhook: WebhookInternalRow,
  payload: AlertPayload,
  timeoutMs = 5000
): Promise<{ statusCode: number; durationMs: number }> {
  const target = await validateAndResolveTarget(webhook.url, webhook.allowLocalLab);
  const body = JSON.stringify(payload);
  const startTime = Date.now();

  const headers: Record<string, string | number> = {
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(body, 'utf8'),
    'User-Agent': USER_AGENT,
    'X-SafeLab-Event': payload.event,
    'X-SafeLab-Delivery': crypto.randomUUID(),
  };

  if (webhook.signingSecret) {
    headers['X-SafeLab-Signature'] = signPayload(body, webhook.signingSecret);
  }

  return new Promise((resolve, reject) => {
    const isHttps = target.url.protocol === 'https:';
    const transport = isHttps ? https : http;
    const req = transport.request(
      {
        protocol: target.url.protocol,
        hostname: target.hostname,
        port: target.port,
        path: `${target.url.pathname || '/'}${target.url.search || ''}`,
        method: 'POST',
        timeout: timeoutMs,
        headers,
        lookup: (_host, _opts, cb) => {
          cb(null, target.resolvedAddress, target.resolvedFamily);
        },
        servername: isHttps && net.isIP(target.hostname) === 0 ? target.hostname : undefined,
      },
      (res) => {
        // Consume and discard response body safely (cap 2 KB)
        let consumed = 0;
        res.on('data', (chunk: Buffer) => {
          consumed += chunk.length;
          if (consumed > 2048) res.destroy();
        });
        res.on('end', () => {
          resolve({
            statusCode: res.statusCode ?? 0,
            durationMs: Date.now() - startTime,
          });
        });
        res.on('error', () => {
          resolve({
            statusCode: res.statusCode ?? 0,
            durationMs: Date.now() - startTime,
          });
        });
      }
    );

    req.on('timeout', () => {
      req.destroy(new Error(`Webhook delivery timed out after ${timeoutMs}ms`));
    });
    req.on('error', (err) => reject(err));
    req.write(body);
    req.end();
  });
}

function recordDelivery(params: {
  webhookId: string;
  scanId: string | null;
  eventType: string;
  triggerReason: string;
  status: 'delivered' | 'failed';
  responseStatus: number | null;
  durationMs: number | null;
  errorMessage: string | null;
  payload: AlertPayload;
}): void {
  const now = new Date().toISOString();
  db.prepare(`
    INSERT INTO webhook_deliveries (
      webhook_id, scan_id, event_type, trigger_reason, status,
      response_status, duration_ms, error_message, payload_preview, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    params.webhookId,
    params.scanId,
    params.eventType,
    params.triggerReason,
    params.status,
    params.responseStatus,
    params.durationMs,
    params.errorMessage,
    JSON.stringify(params.payload),
    now
  );

  db.prepare(`
    UPDATE webhooks
    SET last_triggered_at = ?, last_status_code = ?
    WHERE id = ?
  `).run(now, params.responseStatus, params.webhookId);
}

/**
 * Triggers enabled webhooks automatically when a completed scan has Critical or High issues.
 */
export async function triggerSeverityWebhooksForScan(
  scan: ScanRecord,
  findings: FindingRecord[]
): Promise<{ triggered: number; delivered: number }> {
  const criticalFindings = findings.filter((f) => f.status === 'issue' && f.severity === 'Critical');
  const highFindings = findings.filter((f) => f.status === 'issue' && f.severity === 'High');

  if (criticalFindings.length === 0 && highFindings.length === 0) {
    return { triggered: 0, delivered: 0 };
  }

  const rows = db
    .prepare('SELECT * FROM webhooks WHERE enabled = 1 ORDER BY created_at ASC')
    .all() as Record<string, unknown>[];
  const activeHooks = rows.map((r) => mapWebhookRow(r, true));

  let triggered = 0;
  let delivered = 0;

  for (const hook of activeHooks) {
    const matchesThreshold =
      hook.minSeverity === 'Critical'
        ? criticalFindings.length > 0
        : criticalFindings.length > 0 || highFindings.length > 0;

    if (!matchesThreshold) continue;

    triggered++;
    const flagged = (hook.minSeverity === 'Critical'
      ? criticalFindings
      : [...criticalFindings, ...highFindings]
    ).map((f) => ({
      title: f.title,
      severity: f.severity,
      module: f.module,
    }));

    const triggerReason = `${criticalFindings.length} Critical, ${highFindings.length} High finding(s) detected`;
    const payload: AlertPayload = {
      event: 'scan.severity_alert',
      application: 'SafeLab',
      timestamp: new Date().toISOString(),
      triggerThreshold: hook.minSeverity,
      summary: `SafeLab Alert: Scan ${scan.id} on ${scan.targetUrl} found ${triggerReason}.`,
      scan: {
        id: scan.id,
        targetUrl: scan.targetUrl,
        scanType: scan.scanType,
        securityScore: scan.securityScore,
        assessmentBand: scan.assessmentBand,
        completedAt: scan.completedAt,
        severityCounts: {
          critical: scan.criticalCount,
          high: scan.highCount,
          medium: scan.mediumCount,
          low: scan.lowCount,
          informational: scan.infoCount,
        },
      },
      flaggedFindings: flagged,
    };

    try {
      const result = await sendSignedWebhookPost(hook, payload);
      const ok = result.statusCode >= 200 && result.statusCode < 300;
      if (ok) delivered++;
      recordDelivery({
        webhookId: hook.id,
        scanId: scan.id,
        eventType: 'scan.severity_alert',
        triggerReason,
        status: ok ? 'delivered' : 'failed',
        responseStatus: result.statusCode,
        durationMs: result.durationMs,
        errorMessage: ok ? null : `Endpoint responded with HTTP ${result.statusCode}`,
        payload,
      });
    } catch (err) {
      recordDelivery({
        webhookId: hook.id,
        scanId: scan.id,
        eventType: 'scan.severity_alert',
        triggerReason,
        status: 'failed',
        responseStatus: null,
        durationMs: null,
        errorMessage: err instanceof Error ? err.message : 'Delivery failed',
        payload,
      });
    }
  }

  return { triggered, delivered };
}

/**
 * Sends a safe synthetic test alert to verify a configured webhook endpoint.
 */
export async function sendTestWebhookDelivery(webhookId: string): Promise<{
  ok: boolean;
  responseStatus: number | null;
  durationMs: number | null;
  errorMessage: string | null;
}> {
  const hook = getWebhookInternalById(webhookId);
  if (!hook) {
    throw new Error('Webhook endpoint not found.');
  }

  const payload: AlertPayload = {
    event: 'webhook.test',
    application: 'SafeLab',
    timestamp: new Date().toISOString(),
    triggerThreshold: hook.minSeverity,
    summary: `SafeLab test notification for "${hook.name}" (threshold: ${hook.minSeverity} or higher).`,
    flaggedFindings: [
      {
        title: 'Test alert verification message (no real vulnerability)',
        severity: hook.minSeverity,
        module: 'Webhook Notifier',
      },
    ],
  };

  try {
    const result = await sendSignedWebhookPost(hook, payload);
    const ok = result.statusCode >= 200 && result.statusCode < 300;
    const errorMessage = ok ? null : `Endpoint responded with HTTP ${result.statusCode}`;
    recordDelivery({
      webhookId: hook.id,
      scanId: null,
      eventType: 'webhook.test',
      triggerReason: 'Manual connectivity test',
      status: ok ? 'delivered' : 'failed',
      responseStatus: result.statusCode,
      durationMs: result.durationMs,
      errorMessage,
      payload,
    });
    return {
      ok,
      responseStatus: result.statusCode,
      durationMs: result.durationMs,
      errorMessage,
    };
  } catch (err) {
    const errorMessage = err instanceof Error ? err.message : 'Test delivery failed';
    recordDelivery({
      webhookId: hook.id,
      scanId: null,
      eventType: 'webhook.test',
      triggerReason: 'Manual connectivity test',
      status: 'failed',
      responseStatus: null,
      durationMs: null,
      errorMessage,
      payload,
    });
    return {
      ok: false,
      responseStatus: null,
      durationMs: null,
      errorMessage,
    };
  }
}
