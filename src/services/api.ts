import type {
  DashboardStats,
  FindingRecord,
  ScanRecord,
  ScanScheduleRecord,
  ScanType,
  ScheduleFrequency,
  WebhookDeliveryRecord,
  WebhookRecord,
} from '../types.ts';

async function parseApiResponse<T>(res: Response): Promise<T> {
  const data = (await res.json().catch(() => ({}))) as T & { error?: string };
  if (!res.ok) {
    throw new Error(data.error || `Request failed with status ${res.status}`);
  }
  return data;
}

export const api = {
  async getDashboard(): Promise<DashboardStats> {
    const res = await fetch('/api/dashboard');
    return parseApiResponse<DashboardStats>(res);
  },

  async listScans(params?: { search?: string; status?: string }): Promise<{ scans: ScanRecord[] }> {
    const qs = new URLSearchParams();
    if (params?.search) qs.set('search', params.search);
    if (params?.status && params.status !== 'all') qs.set('status', params.status);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    const res = await fetch(`/api/scans${suffix}`);
    return parseApiResponse<{ scans: ScanRecord[] }>(res);
  },

  async startScan(payload: {
    targetUrl: string;
    scanType: ScanType;
    authorized: boolean;
    allowLocalLab: boolean;
    requestTimeoutMs: number;
    followRedirects: boolean;
  }): Promise<{ scan: ScanRecord }> {
    const res = await fetch('/api/scans', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    return parseApiResponse<{ scan: ScanRecord }>(res);
  },

  async getScan(scanId: string): Promise<{ scan: ScanRecord; findings: FindingRecord[] }> {
    const res = await fetch(`/api/scans/${encodeURIComponent(scanId)}`);
    return parseApiResponse<{ scan: ScanRecord; findings: FindingRecord[] }>(res);
  },

  async getFinding(
    scanId: string,
    findingId: number
  ): Promise<{ scan: ScanRecord; finding: FindingRecord }> {
    const res = await fetch(
      `/api/scans/${encodeURIComponent(scanId)}/findings/${encodeURIComponent(String(findingId))}`
    );
    return parseApiResponse<{ scan: ScanRecord; finding: FindingRecord }>(res);
  },

  async deleteScan(scanId: string): Promise<{ deleted: boolean; id: string }> {
    const res = await fetch(`/api/scans/${encodeURIComponent(scanId)}`, {
      method: 'DELETE',
    });
    return parseApiResponse<{ deleted: boolean; id: string }>(res);
  },

  getPdfDownloadUrl(scanId: string): string {
    return `/api/scans/${encodeURIComponent(scanId)}/report.pdf`;
  },

  async listWebhooks(): Promise<{
    webhooks: WebhookRecord[];
    deliveries: WebhookDeliveryRecord[];
  }> {
    const res = await fetch('/api/webhooks');
    return parseApiResponse<{ webhooks: WebhookRecord[]; deliveries: WebhookDeliveryRecord[] }>(res);
  },

  async createWebhook(payload: {
    name: string;
    url: string;
    signingSecret?: string;
    minSeverity: 'Critical' | 'High';
    allowLocalLab: boolean;
  }): Promise<{ webhook: WebhookRecord }> {
    const res = await fetch('/api/webhooks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    return parseApiResponse<{ webhook: WebhookRecord }>(res);
  },

  async updateWebhook(
    id: string,
    patch: { enabled?: boolean; minSeverity?: 'Critical' | 'High'; name?: string }
  ): Promise<{ webhook: WebhookRecord }> {
    const res = await fetch(`/api/webhooks/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(patch),
    });
    return parseApiResponse<{ webhook: WebhookRecord }>(res);
  },

  async testWebhook(id: string): Promise<{
    result: {
      ok: boolean;
      responseStatus: number | null;
      durationMs: number | null;
      errorMessage: string | null;
    };
  }> {
    const res = await fetch(`/api/webhooks/${encodeURIComponent(id)}/test`, {
      method: 'POST',
    });
    return parseApiResponse(res);
  },

  async deleteWebhook(id: string): Promise<{ deleted: boolean; id: string }> {
    const res = await fetch(`/api/webhooks/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
    return parseApiResponse<{ deleted: boolean; id: string }>(res);
  },

  async listSchedules(): Promise<{ schedules: ScanScheduleRecord[] }> {
    const res = await fetch('/api/schedules');
    return parseApiResponse<{ schedules: ScanScheduleRecord[] }>(res);
  },

  async createSchedule(payload: {
    name: string;
    targetUrl: string;
    scanType: ScanType;
    frequency: ScheduleFrequency;
    runHourUtc: number;
    dayOfWeek: number | null;
    authorized: boolean;
    allowLocalLab: boolean;
    requestTimeoutMs: number;
    followRedirects: boolean;
  }): Promise<{ schedule: ScanScheduleRecord }> {
    const res = await fetch('/api/schedules', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    return parseApiResponse<{ schedule: ScanScheduleRecord }>(res);
  },

  async updateSchedule(
    id: string,
    patch: { enabled?: boolean; frequency?: ScheduleFrequency; runHourUtc?: number; dayOfWeek?: number | null }
  ): Promise<{ schedule: ScanScheduleRecord }> {
    const res = await fetch(`/api/schedules/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(patch),
    });
    return parseApiResponse<{ schedule: ScanScheduleRecord }>(res);
  },

  async runScheduleNow(id: string): Promise<{ scan: ScanRecord; schedule: ScanScheduleRecord }> {
    const res = await fetch(`/api/schedules/${encodeURIComponent(id)}/run`, {
      method: 'POST',
    });
    return parseApiResponse<{ scan: ScanRecord; schedule: ScanScheduleRecord }>(res);
  },

  async deleteSchedule(id: string): Promise<{ deleted: boolean; id: string }> {
    const res = await fetch(`/api/schedules/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
    return parseApiResponse<{ deleted: boolean; id: string }>(res);
  },
};
