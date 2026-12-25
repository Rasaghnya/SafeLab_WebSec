import express, { type Request, type Response } from 'express';
import path from 'node:path';
import { createServer as createViteServer } from 'vite';
import {
  deleteScanById,
  getDashboardStats,
  getFindingById,
  getFindingsForScan,
  getScanById,
  listScans,
} from './server/db.ts';
import {
  checkScanRateLimit,
  DEFAULT_TIMEOUT_MS,
  MAX_TIMEOUT_MS,
  MIN_TIMEOUT_MS,
  SafetyValidationError,
  validateAndResolveTarget,
} from './server/safety.ts';
import { initiateScan, SEVERITY_DEDUCTIONS } from './server/scanner/assessmentEngine.ts';
import { generateScanPdfBuffer } from './server/scanner/pdfReport.ts';
import type { ScanType, ScheduleFrequency } from './server/types.ts';
import {
  createSchedule,
  deleteSchedule,
  listSchedules,
  runScheduleNow,
  startScanScheduler,
  updateSchedule,
} from './server/scheduler.ts';
import {
  createWebhook,
  deleteWebhook,
  getWebhookById,
  listWebhookDeliveries,
  listWebhooks,
  sendTestWebhookDelivery,
  updateWebhook,
  type WebhookMinSeverity,
} from './server/webhookNotifier.ts';

const VALID_SCAN_TYPES: ScanType[] = [
  'headers',
  'cookies',
  'tls',
  'directories',
  'misconfigurations',
  'complete',
];

async function startServer() {
  const app = express();
  const PORT = 3000;

  app.disable('x-powered-by');
  app.use(express.json({ limit: '64kb' }));

  // Defensive security headers on SafeLab's own API & UI responses
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    next();
  });

  // ── Dashboard Statistics ──────────────────────────────────────────────────
  app.get('/api/dashboard', (_req: Request, res: Response) => {
    try {
      const stats = getDashboardStats();
      res.json({
        ...stats,
        scoringRubric: SEVERITY_DEDUCTIONS,
        activeWebhookCount: listWebhooks().filter((w) => w.enabled).length,
        activeScheduleCount: listSchedules().filter((s) => s.enabled).length,
      });
    } catch (err) {
      console.error('Dashboard error:', err);
      res.status(500).json({ error: 'Failed to load dashboard statistics.' });
    }
  });

  // ── Scans REST Endpoints ──────────────────────────────────────────────────
  app.get('/api/scans', (req: Request, res: Response) => {
    try {
      const search = typeof req.query.search === 'string' ? req.query.search : undefined;
      const status = typeof req.query.status === 'string' ? req.query.status : undefined;
      const limit = typeof req.query.limit === 'string' ? Number(req.query.limit) : 100;
      const scans = listScans({ search, status, limit: Number.isFinite(limit) ? limit : 100 });
      res.json({ scans });
    } catch (err) {
      console.error('List scans error:', err);
      res.status(500).json({ error: 'Failed to retrieve scan history.' });
    }
  });

  app.post('/api/scans', async (req: Request, res: Response) => {
    try {
      const clientKey = req.ip || req.socket.remoteAddress || 'local-client';
      const limitCheck = checkScanRateLimit(clientKey);
      if (!limitCheck.allowed) {
        res.status(429).json({
          error: `Please wait ${(limitCheck.retryAfterMs / 1000).toFixed(1)}s before starting another scan.`,
        });
        return;
      }

      const body = (req.body ?? {}) as Record<string, unknown>;
      const targetUrl = typeof body.targetUrl === 'string' ? body.targetUrl.trim() : '';
      const scanType = (typeof body.scanType === 'string' ? body.scanType : 'complete') as ScanType;
      const authorized = body.authorized === true;
      const allowLocalLab = body.allowLocalLab === true;
      const followRedirects = body.followRedirects !== false;
      const rawTimeout = Number(body.requestTimeoutMs ?? DEFAULT_TIMEOUT_MS);
      const requestTimeoutMs = Number.isFinite(rawTimeout)
        ? Math.min(MAX_TIMEOUT_MS, Math.max(MIN_TIMEOUT_MS, Math.round(rawTimeout)))
        : DEFAULT_TIMEOUT_MS;

      if (!authorized) {
        res.status(400).json({
          error: 'Explicit authorization confirmation is required before initiating any security scan.',
        });
        return;
      }

      if (!VALID_SCAN_TYPES.includes(scanType)) {
        res.status(400).json({ error: 'Invalid scan type selected.' });
        return;
      }

      if (!targetUrl) {
        res.status(400).json({ error: 'Target URL is required.' });
        return;
      }

      const scan = await initiateScan({
        targetUrl,
        scanType,
        allowLocalLab,
        authorized,
        requestTimeoutMs,
        followRedirects,
      });

      res.status(202).json({ scan });
    } catch (err) {
      if (err instanceof SafetyValidationError) {
        res.status(400).json({ error: err.message, code: err.code });
        return;
      }
      console.error('Create scan error:', err);
      res.status(500).json({ error: 'Failed to start security scan.' });
    }
  });

  app.get('/api/scans/:id', (req: Request, res: Response) => {
    try {
      const scanId = String(req.params.id);
      const scan = getScanById(scanId);
      if (!scan) {
        res.status(404).json({ error: 'Scan record not found.' });
        return;
      }
      const findings = getFindingsForScan(scanId);
      res.json({ scan, findings });
    } catch (err) {
      console.error('Get scan error:', err);
      res.status(500).json({ error: 'Failed to fetch scan details.' });
    }
  });

  app.get('/api/scans/:id/findings/:findingId', (req: Request, res: Response) => {
    try {
      const scanId = String(req.params.id);
      const findingId = Number(req.params.findingId);
      if (!Number.isInteger(findingId) || findingId <= 0) {
        res.status(400).json({ error: 'Invalid finding ID.' });
        return;
      }
      const scan = getScanById(scanId);
      if (!scan) {
        res.status(404).json({ error: 'Scan record not found.' });
        return;
      }
      const finding = getFindingById(scanId, findingId);
      if (!finding) {
        res.status(404).json({ error: 'Finding not found for this scan.' });
        return;
      }
      res.json({ scan, finding });
    } catch (err) {
      console.error('Get finding error:', err);
      res.status(500).json({ error: 'Failed to fetch finding details.' });
    }
  });

  app.delete('/api/scans/:id', (req: Request, res: Response) => {
    try {
      const scanId = String(req.params.id);
      const deleted = deleteScanById(scanId);
      if (!deleted) {
        res.status(404).json({ error: 'Scan record not found.' });
        return;
      }
      res.json({ deleted: true, id: scanId });
    } catch (err) {
      console.error('Delete scan error:', err);
      res.status(500).json({ error: 'Failed to delete scan record.' });
    }
  });

  // ── Downloadable PDF Report Endpoint ──────────────────────────────────────
  app.get('/api/scans/:id/report.pdf', async (req: Request, res: Response) => {
    try {
      const scanId = String(req.params.id);
      const scan = getScanById(scanId);
      if (!scan) {
        res.status(404).json({ error: 'Scan record not found.' });
        return;
      }
      if (scan.status !== 'completed') {
        res.status(400).json({ error: 'PDF reports can only be generated for completed scans.' });
        return;
      }
      const findings = getFindingsForScan(scanId);
      const pdfBuffer = await generateScanPdfBuffer(scan, findings);

      const safeFilename = `SafeLab-Report-${scan.id.replace(/[^a-zA-Z0-9_-]/g, '')}.pdf`;
      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader('Content-Disposition', `attachment; filename="${safeFilename}"`);
      res.setHeader('Content-Length', String(pdfBuffer.length));
      res.send(pdfBuffer);
    } catch (err) {
      console.error('PDF generation error:', err);
      res.status(500).json({ error: 'Failed to generate PDF report.' });
    }
  });

  // ── Webhook Alert Notification Endpoints ──────────────────────────────────
  app.get('/api/webhooks', (_req: Request, res: Response) => {
    try {
      res.json({
        webhooks: listWebhooks(),
        deliveries: listWebhookDeliveries(50),
      });
    } catch (err) {
      console.error('List webhooks error:', err);
      res.status(500).json({ error: 'Failed to load webhook alerts configuration.' });
    }
  });

  app.post('/api/webhooks', async (req: Request, res: Response) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const name = typeof body.name === 'string' ? body.name.trim() : '';
      const url = typeof body.url === 'string' ? body.url.trim() : '';
      const signingSecret = typeof body.signingSecret === 'string' ? body.signingSecret : null;
      const minSeverity: WebhookMinSeverity = body.minSeverity === 'Critical' ? 'Critical' : 'High';
      const allowLocalLab = body.allowLocalLab === true;

      if (!name || name.length > 80) {
        res.status(400).json({ error: 'Please provide a descriptive webhook name (1–80 characters).' });
        return;
      }

      // Enforce SSRF validation before saving webhook destination URL
      await validateAndResolveTarget(url, allowLocalLab);

      const webhook = createWebhook({
        name,
        url,
        signingSecret,
        minSeverity,
        allowLocalLab,
      });

      res.status(201).json({ webhook });
    } catch (err) {
      if (err instanceof SafetyValidationError) {
        res.status(400).json({ error: err.message, code: err.code });
        return;
      }
      console.error('Create webhook error:', err);
      res.status(500).json({ error: 'Failed to register webhook endpoint.' });
    }
  });

  app.patch('/api/webhooks/:id', (req: Request, res: Response) => {
    try {
      const id = String(req.params.id);
      const body = (req.body ?? {}) as Record<string, unknown>;
      const patch: Parameters<typeof updateWebhook>[1] = {};
      if (typeof body.enabled === 'boolean') patch.enabled = body.enabled;
      if (body.minSeverity === 'Critical' || body.minSeverity === 'High') {
        patch.minSeverity = body.minSeverity;
      }
      if (typeof body.name === 'string' && body.name.trim().length > 0) {
        patch.name = body.name.trim().slice(0, 80);
      }

      const updated = updateWebhook(id, patch);
      if (!updated) {
        res.status(404).json({ error: 'Webhook endpoint not found.' });
        return;
      }
      res.json({ webhook: updated });
    } catch (err) {
      console.error('Update webhook error:', err);
      res.status(500).json({ error: 'Failed to update webhook endpoint.' });
    }
  });

  app.post('/api/webhooks/:id/test', async (req: Request, res: Response) => {
    try {
      const id = String(req.params.id);
      const existing = getWebhookById(id);
      if (!existing) {
        res.status(404).json({ error: 'Webhook endpoint not found.' });
        return;
      }
      const result = await sendTestWebhookDelivery(id);
      res.json({ result });
    } catch (err) {
      console.error('Test webhook error:', err);
      res.status(500).json({ error: 'Failed to send test webhook delivery.' });
    }
  });

  app.delete('/api/webhooks/:id', (req: Request, res: Response) => {
    try {
      const id = String(req.params.id);
      const deleted = deleteWebhook(id);
      if (!deleted) {
        res.status(404).json({ error: 'Webhook endpoint not found.' });
        return;
      }
      res.json({ deleted: true, id });
    } catch (err) {
      console.error('Delete webhook error:', err);
      res.status(500).json({ error: 'Failed to delete webhook endpoint.' });
    }
  });

  // ── Recurring Scan Schedules REST Endpoints ───────────────────────────────
  app.get('/api/schedules', (_req: Request, res: Response) => {
    try {
      res.json({ schedules: listSchedules() });
    } catch (err) {
      console.error('List schedules error:', err);
      res.status(500).json({ error: 'Failed to load scheduled scans.' });
    }
  });

  app.post('/api/schedules', async (req: Request, res: Response) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const name = typeof body.name === 'string' ? body.name.trim() : '';
      const targetUrl = typeof body.targetUrl === 'string' ? body.targetUrl.trim() : '';
      const scanType = (typeof body.scanType === 'string' ? body.scanType : 'complete') as ScanType;
      const frequency: ScheduleFrequency = body.frequency === 'weekly' ? 'weekly' : 'daily';
      const runHourUtc = Number(body.runHourUtc ?? 2);
      const dayOfWeek =
        body.dayOfWeek === null || body.dayOfWeek === undefined
          ? null
          : Number(body.dayOfWeek);
      const authorized = body.authorized === true;
      const allowLocalLab = body.allowLocalLab === true;
      const followRedirects = body.followRedirects !== false;
      const rawTimeout = Number(body.requestTimeoutMs ?? DEFAULT_TIMEOUT_MS);
      const requestTimeoutMs = Number.isFinite(rawTimeout)
        ? Math.min(MAX_TIMEOUT_MS, Math.max(MIN_TIMEOUT_MS, Math.round(rawTimeout)))
        : DEFAULT_TIMEOUT_MS;

      if (!name || name.length > 80) {
        res.status(400).json({ error: 'Please provide a schedule name (1–80 characters).' });
        return;
      }
      if (!authorized) {
        res.status(400).json({ error: 'Explicit authorization confirmation is required for scheduled scans.' });
        return;
      }
      if (!VALID_SCAN_TYPES.includes(scanType)) {
        res.status(400).json({ error: 'Invalid scan type selected.' });
        return;
      }
      if (!Number.isFinite(runHourUtc) || runHourUtc < 0 || runHourUtc > 23) {
        res.status(400).json({ error: 'Run hour must be between 0 and 23 UTC.' });
        return;
      }

      const schedule = await createSchedule({
        name,
        targetUrl,
        scanType,
        frequency,
        runHourUtc,
        dayOfWeek: frequency === 'weekly' && dayOfWeek !== null && Number.isFinite(dayOfWeek) ? dayOfWeek : null,
        allowLocalLab,
        authorized,
        requestTimeoutMs,
        followRedirects,
      });

      res.status(201).json({ schedule });
    } catch (err) {
      if (err instanceof SafetyValidationError) {
        res.status(400).json({ error: err.message, code: err.code });
        return;
      }
      console.error('Create schedule error:', err);
      res.status(500).json({ error: 'Failed to create scheduled scan.' });
    }
  });

  app.patch('/api/schedules/:id', (req: Request, res: Response) => {
    try {
      const id = String(req.params.id);
      const body = (req.body ?? {}) as Record<string, unknown>;
      const patch: Parameters<typeof updateSchedule>[1] = {};
      if (typeof body.enabled === 'boolean') patch.enabled = body.enabled;
      if (body.frequency === 'daily' || body.frequency === 'weekly') patch.frequency = body.frequency;
      if (typeof body.runHourUtc === 'number' && Number.isFinite(body.runHourUtc)) {
        patch.runHourUtc = body.runHourUtc;
      }
      if (body.dayOfWeek === null || (typeof body.dayOfWeek === 'number' && Number.isFinite(body.dayOfWeek))) {
        patch.dayOfWeek = body.dayOfWeek;
      }
      const updated = updateSchedule(id, patch);
      if (!updated) {
        res.status(404).json({ error: 'Schedule not found.' });
        return;
      }
      res.json({ schedule: updated });
    } catch (err) {
      console.error('Update schedule error:', err);
      res.status(500).json({ error: 'Failed to update schedule.' });
    }
  });

  app.post('/api/schedules/:id/run', async (req: Request, res: Response) => {
    try {
      const id = String(req.params.id);
      const { scan, schedule } = await runScheduleNow(id);
      res.status(202).json({ scan, schedule });
    } catch (err) {
      if (err instanceof SafetyValidationError) {
        res.status(400).json({ error: err.message, code: err.code });
        return;
      }
      const msg = err instanceof Error ? err.message : 'Failed to trigger scheduled scan.';
      res.status(msg === 'Schedule not found.' ? 404 : 500).json({ error: msg });
    }
  });

  app.delete('/api/schedules/:id', (req: Request, res: Response) => {
    try {
      const id = String(req.params.id);
      const deleted = deleteSchedule(id);
      if (!deleted) {
        res.status(404).json({ error: 'Schedule not found.' });
        return;
      }
      res.json({ deleted: true, id });
    } catch (err) {
      console.error('Delete schedule error:', err);
      res.status(500).json({ error: 'Failed to delete schedule.' });
    }
  });

  // ── Vite Dev / Production Static Serving ──────────────────────────────────
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  startScanScheduler();
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`SafeLab server running on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Fatal server startup error:', err);
  process.exit(1);
});
