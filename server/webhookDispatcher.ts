import crypto from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { USER_AGENT, validateAndResolveTarget } from './safety.ts';
import type { Severity } from './types.ts';

// Derived server-side key (no plaintext secrets stored in Firestore)
const SERVER_WEBHOOK_KEY =
  process.env.WEBHOOK_SIGNING_MASTER_KEY && process.env.WEBHOOK_SIGNING_MASTER_KEY.length >= 16
    ? process.env.WEBHOOK_SIGNING_MASTER_KEY
    : crypto.randomBytes(32).toString('hex');

export interface WebhookDispatchTarget {
  id: string;
  name: string;
  url: string;
  minSeverity: 'Critical' | 'High';
  allowLocalLab: boolean;
  hmacSigned: boolean;
}

export interface AlertPayload {
  event: 'scan.severity_alert' | 'webhook.test';
  application: 'SafeLab';
  timestamp: string;
  triggerThreshold: 'Critical' | 'High';
  summary: string;
  scan?: {
    id: string;
    targetUrl: string;
    scanType: string;
    securityScore: number | null;
    assessmentBand: string | null;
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

export interface WebhookDispatchOutcome {
  webhookId: string;
  webhookName: string;
  eventType: 'scan.severity_alert' | 'webhook.test';
  triggerReason: string;
  status: 'delivered' | 'failed';
  responseStatus: number | null;
  durationMs: number | null;
  errorMessage: string | null;
  payloadPreview: string;
}

function deriveSignature(ownerUid: string, webhookId: string, body: string): string {
  const perHookKey = crypto
    .createHmac('sha256', SERVER_WEBHOOK_KEY)
    .update(`${ownerUid}:${webhookId}`, 'utf8')
    .digest();
  const digest = crypto.createHmac('sha256', perHookKey).update(body, 'utf8').digest('hex');
  return `sha256=${digest}`;
}

export async function dispatchWebhookRequest(
  ownerUid: string,
  targetHook: WebhookDispatchTarget,
  payload: AlertPayload,
  triggerReason: string,
  timeoutMs = 5000
): Promise<WebhookDispatchOutcome> {
  const body = JSON.stringify(payload);
  const preview = body.slice(0, 3900);

  try {
    const resolved = await validateAndResolveTarget(targetHook.url, targetHook.allowLocalLab);
    const startTime = Date.now();
    const headers: Record<string, string | number> = {
      'Content-Type': 'application/json',
      'Content-Length': Buffer.byteLength(body, 'utf8'),
      'User-Agent': USER_AGENT,
      'X-SafeLab-Event': payload.event,
      'X-SafeLab-Delivery': crypto.randomUUID(),
    };

    if (targetHook.hmacSigned) {
      headers['X-SafeLab-Signature'] = deriveSignature(ownerUid, targetHook.id, body);
    }

    const result = await new Promise<{ statusCode: number; durationMs: number }>(
      (resolve, reject) => {
        const isHttps = resolved.url.protocol === 'https:';
        const transport = isHttps ? https : http;
        const req = transport.request(
          {
            protocol: resolved.url.protocol,
            hostname: resolved.hostname,
            port: resolved.port,
            path: `${resolved.url.pathname || '/'}${resolved.url.search || ''}`,
            method: 'POST',
            timeout: timeoutMs,
            headers,
            lookup: (_host, _opts, cb) => {
              cb(null, resolved.resolvedAddress, resolved.resolvedFamily);
            },
            servername: isHttps && net.isIP(resolved.hostname) === 0 ? resolved.hostname : undefined,
          },
          (res) => {
            let consumed = 0;
            res.on('data', (chunk: Buffer) => {
              consumed += chunk.length;
              if (consumed > 2048) res.destroy();
            });
            res.on('end', () => {
              resolve({ statusCode: res.statusCode ?? 0, durationMs: Date.now() - startTime });
            });
            res.on('error', () => {
              resolve({ statusCode: res.statusCode ?? 0, durationMs: Date.now() - startTime });
            });
          }
        );

        req.on('timeout', () => {
          req.destroy(new Error(`Webhook delivery timed out after ${timeoutMs}ms`));
        });
        req.on('error', (err) => reject(err));
        req.write(body);
        req.end();
      }
    );

    const ok = result.statusCode >= 200 && result.statusCode < 300;
    return {
      webhookId: targetHook.id,
      webhookName: targetHook.name.slice(0, 80),
      eventType: payload.event,
      triggerReason: triggerReason.slice(0, 200),
      status: ok ? 'delivered' : 'failed',
      responseStatus: result.statusCode,
      durationMs: result.durationMs,
      errorMessage: ok ? null : `Endpoint responded with HTTP ${result.statusCode}`,
      payloadPreview: preview,
    };
  } catch (err) {
    return {
      webhookId: targetHook.id,
      webhookName: targetHook.name.slice(0, 80),
      eventType: payload.event,
      triggerReason: triggerReason.slice(0, 200),
      status: 'failed',
      responseStatus: null,
      durationMs: null,
      errorMessage: (err instanceof Error ? err.message : 'Delivery failed').slice(0, 500),
      payloadPreview: preview,
    };
  }
}
