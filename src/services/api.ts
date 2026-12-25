import { auth } from '../lib/firebase.ts';
import type {
  FindingRecord,
  ScanRecord,
  ScanType,
  StatelessScanPayload,
  WebhookRecord,
} from '../types.ts';

async function getAuthHeaders(): Promise<Record<string, string>> {
  const user = auth.currentUser;
  if (!user) {
    throw new Error('Please sign in with Google to run security scans.');
  }
  const token = await user.getIdToken();
  return {
    'Content-Type': 'application/json',
    Authorization: `Bearer ${token}`,
  };
}

async function parseApiResponse<T>(res: Response): Promise<T> {
  const data = (await res.json().catch(() => ({}))) as T & { error?: string };
  if (!res.ok) {
    throw new Error(data.error || `Request failed with status ${res.status}`);
  }
  return data;
}

export interface WebhookOutcomeDto {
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

export const api = {
  async validateTarget(url: string, allowLocalLab: boolean): Promise<{ valid: boolean; normalizedUrl: string }> {
    const headers = await getAuthHeaders();
    const res = await fetch('/api/validate-target', {
      method: 'POST',
      headers,
      body: JSON.stringify({ url, allowLocalLab }),
    });
    return parseApiResponse(res);
  },

  async runScan(payload: {
    targetUrl: string;
    scanType: ScanType;
    authorized: boolean;
    allowLocalLab: boolean;
    requestTimeoutMs: number;
    followRedirects: boolean;
  }): Promise<{ result: StatelessScanPayload }> {
    const headers = await getAuthHeaders();
    const res = await fetch('/api/scans/run', {
      method: 'POST',
      headers,
      body: JSON.stringify(payload),
    });
    return parseApiResponse(res);
  },

  async downloadPdfReport(scan: ScanRecord, findings: FindingRecord[]): Promise<void> {
    const headers = await getAuthHeaders();
    const res = await fetch('/api/reports/pdf', {
      method: 'POST',
      headers,
      body: JSON.stringify({ scan, findings }),
    });
    if (!res.ok) {
      const errData = (await res.json().catch(() => ({}))) as { error?: string };
      throw new Error(errData.error || 'Failed to generate PDF report.');
    }
    const blob = await res.blob();
    const objectUrl = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = objectUrl;
    link.download = `SafeLab-Report-${scan.id.replace(/[^a-zA-Z0-9_-]/g, '')}.pdf`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(objectUrl);
  },

  async testWebhook(webhook: WebhookRecord): Promise<{ outcome: WebhookOutcomeDto }> {
    const headers = await getAuthHeaders();
    const res = await fetch('/api/webhooks/test', {
      method: 'POST',
      headers,
      body: JSON.stringify({
        webhook: {
          id: webhook.id,
          name: webhook.name,
          url: webhook.url,
          minSeverity: webhook.minSeverity,
          allowLocalLab: webhook.allowLocalLab,
          hmacSigned: webhook.hmacSigned,
        },
      }),
    });
    return parseApiResponse(res);
  },

  async dispatchScanWebhooks(
    webhooks: WebhookRecord[],
    scan: ScanRecord,
    findings: StatelessScanPayload['findings']
  ): Promise<{ outcomes: WebhookOutcomeDto[] }> {
    const enabled = webhooks.filter((w) => w.enabled);
    if (enabled.length === 0) return { outcomes: [] };
    const headers = await getAuthHeaders();
    const res = await fetch('/api/webhooks/dispatch-scan', {
      method: 'POST',
      headers,
      body: JSON.stringify({
        webhooks: enabled.map((w) => ({
          id: w.id,
          name: w.name,
          url: w.url,
          minSeverity: w.minSeverity,
          allowLocalLab: w.allowLocalLab,
          hmacSigned: w.hmacSigned,
        })),
        scan,
        findings: findings.map((f) => ({
          title: f.title,
          severity: f.severity,
          module: f.module,
          status: f.status,
        })),
      }),
    });
    return parseApiResponse(res);
  },
};
