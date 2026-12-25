import express, { type Response } from 'express';
import path from 'node:path';
import { createServer as createViteServer } from 'vite';
import { requireFirebaseAuth, type AuthenticatedRequest } from './server/authMiddleware.ts';
import {
  checkScanRateLimit,
  DEFAULT_TIMEOUT_MS,
  MAX_TIMEOUT_MS,
  MIN_TIMEOUT_MS,
  SafetyValidationError,
  validateAndResolveTarget,
} from './server/safety.ts';
import { generateScanPdfBuffer } from './server/scanner/pdfReport.ts';
import { executeStatelessScan, SEVERITY_DEDUCTIONS } from './server/scanner/runner.ts';
import type { FindingRecord, ScanRecord, ScanType, Severity } from './server/types.ts';
import {
  dispatchWebhookRequest,
  type AlertPayload,
  type WebhookDispatchTarget,
} from './server/webhookDispatcher.ts';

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
  app.use(express.json({ limit: '512kb' }));

  // Defensive headers on SafeLab responses
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    next();
  });

  // Public rubric metadata (non-sensitive)
  app.get('/api/meta', (_req, res) => {
    res.json({ scoringRubric: SEVERITY_DEDUCTIONS });
  });

  // All operational API routes require a verified Firebase Google ID token
  app.use('/api', requireFirebaseAuth);

  // ── Validate target URL & DNS (for schedules & webhooks) ─────────────────
  app.post('/api/validate-target', async (req: AuthenticatedRequest, res: Response) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const url = typeof body.url === 'string' ? body.url.trim() : '';
      const allowLocalLab = body.allowLocalLab === true;
      const validated = await validateAndResolveTarget(url, allowLocalLab);
      res.json({ valid: true, normalizedUrl: validated.normalizedUrl });
    } catch (err) {
      if (err instanceof SafetyValidationError) {
        res.status(400).json({ error: err.message, code: err.code });
        return;
      }
      res.status(400).json({ error: 'Invalid target URL.' });
    }
  });

  // ── Execute Stateless Security Scan ───────────────────────────────────────
  app.post('/api/scans/run', async (req: AuthenticatedRequest, res: Response) => {
    try {
      const clientKey = req.user?.uid ?? req.ip ?? 'client';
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

      const result = await executeStatelessScan({
        targetUrl,
        scanType,
        allowLocalLab,
        authorized,
        requestTimeoutMs,
        followRedirects,
      });

      res.status(200).json({ result });
    } catch (err) {
      if (err instanceof SafetyValidationError) {
        res.status(400).json({ error: err.message, code: err.code });
        return;
      }
      console.error('Scan execution error:', err);
      res.status(500).json({ error: 'Failed to execute security scan.' });
    }
  });

  // ── Generate Binary PDF Report from Authenticated Scan Payload ───────────
  app.post('/api/reports/pdf', async (req: AuthenticatedRequest, res: Response) => {
    try {
      const body = (req.body ?? {}) as { scan?: Partial<ScanRecord>; findings?: Partial<FindingRecord>[] };
      if (!body.scan || typeof body.scan.id !== 'string' || typeof body.scan.targetUrl !== 'string') {
        res.status(400).json({ error: 'Valid scan data is required to generate a PDF report.' });
        return;
      }

      const safeScan: ScanRecord = {
        id: body.scan.id.slice(0, 128),
        targetUrl: body.scan.targetUrl.slice(0, 2048),
        normalizedUrl: (body.scan.normalizedUrl ?? body.scan.targetUrl).slice(0, 2048),
        scanType: VALID_SCAN_TYPES.includes(body.scan.scanType as ScanType)
          ? (body.scan.scanType as ScanType)
          : 'complete',
        status: body.scan.status === 'failed' ? 'failed' : 'completed',
        allowLocalLab: Boolean(body.scan.allowLocalLab),
        authorized: Boolean(body.scan.authorized),
        requestTimeoutMs: Number(body.scan.requestTimeoutMs ?? 6000),
        followRedirects: body.scan.followRedirects !== false,
        httpStatusCode: body.scan.httpStatusCode ?? null,
        finalUrl: body.scan.finalUrl ?? null,
        redirectCount: Number(body.scan.redirectCount ?? 0),
        serverBanner: body.scan.serverBanner ?? null,
        responseTimeMs: body.scan.responseTimeMs ?? null,
        durationMs: body.scan.durationMs ?? null,
        securityScore: body.scan.securityScore ?? null,
        assessmentBand: body.scan.assessmentBand ?? null,
        assessmentSummary: body.scan.assessmentSummary ?? null,
        progressPercent: 100,
        currentStage: 'Completed',
        stageLog: [],
        moduleChecks: Array.isArray(body.scan.moduleChecks) ? body.scan.moduleChecks.slice(0, 40) : [],
        errorMessage: body.scan.errorMessage ?? null,
        totalFindings: Number(body.scan.totalFindings ?? 0),
        criticalCount: Number(body.scan.criticalCount ?? 0),
        highCount: Number(body.scan.highCount ?? 0),
        mediumCount: Number(body.scan.mediumCount ?? 0),
        lowCount: Number(body.scan.lowCount ?? 0),
        infoCount: Number(body.scan.infoCount ?? 0),
        createdAt: String(body.scan.createdAt ?? new Date().toISOString()),
        completedAt: body.scan.completedAt ? String(body.scan.completedAt) : new Date().toISOString(),
      };

      const safeFindings: FindingRecord[] = (Array.isArray(body.findings) ? body.findings : [])
        .slice(0, 150)
        .map((f, i) => ({
          id: i + 1,
          scanId: safeScan.id,
          checkKey: String(f.checkKey ?? `check-${i}`),
          module: String(f.module ?? 'Assessment'),
          title: String(f.title ?? 'Finding'),
          severity: (['Critical', 'High', 'Medium', 'Low', 'Informational'].includes(String(f.severity))
            ? f.severity
            : 'Informational') as Severity,
          status: f.status === 'pass' ? 'pass' : 'issue',
          description: String(f.description ?? ''),
          evidence: String(f.evidence ?? ''),
          potentialImpact: String(f.potentialImpact ?? ''),
          recommendedRemediation: String(f.recommendedRemediation ?? ''),
          technicalExplanation: String(f.technicalExplanation ?? ''),
          whyItMatters: String(f.whyItMatters ?? ''),
          secureConfigExample: String(f.secureConfigExample ?? ''),
          secureConfigLang: String(f.secureConfigLang ?? 'text'),
          referenceUrl: typeof f.referenceUrl === 'string' ? f.referenceUrl : undefined,
          scoreDeduction: Number(f.scoreDeduction ?? 0),
          createdAt: String(f.createdAt ?? safeScan.createdAt),
        }));

      const pdfBuffer = await generateScanPdfBuffer(safeScan, safeFindings);
      const safeFilename = `SafeLab-Report-${safeScan.id.replace(/[^a-zA-Z0-9_-]/g, '')}.pdf`;
      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader('Content-Disposition', `attachment; filename="${safeFilename}"`);
      res.setHeader('Content-Length', String(pdfBuffer.length));
      res.send(pdfBuffer);
    } catch (err) {
      console.error('PDF generation error:', err);
      res.status(500).json({ error: 'Failed to generate PDF report.' });
    }
  });

  // ── Dispatch Webhook Alerts (SSRF-safe, HMAC signed server-side) ──────────
  app.post('/api/webhooks/test', async (req: AuthenticatedRequest, res: Response) => {
    try {
      const hook = (req.body ?? {}).webhook as Partial<WebhookDispatchTarget> | undefined;
      if (!hook || !hook.id || !hook.name || !hook.url) {
        res.status(400).json({ error: 'Valid webhook endpoint metadata is required.' });
        return;
      }

      const targetHook: WebhookDispatchTarget = {
        id: String(hook.id).slice(0, 128),
        name: String(hook.name).slice(0, 80),
        url: String(hook.url).slice(0, 2048),
        minSeverity: hook.minSeverity === 'Critical' ? 'Critical' : 'High',
        allowLocalLab: hook.allowLocalLab === true,
        hmacSigned: hook.hmacSigned !== false,
      };

      const payload: AlertPayload = {
        event: 'webhook.test',
        application: 'SafeLab',
        timestamp: new Date().toISOString(),
        triggerThreshold: targetHook.minSeverity,
        summary: `SafeLab test notification for "${targetHook.name}" (threshold: ${targetHook.minSeverity} or higher).`,
        flaggedFindings: [
          {
            title: 'Test alert verification message (no real vulnerability)',
            severity: targetHook.minSeverity,
            module: 'Webhook Notifier',
          },
        ],
      };

      const outcome = await dispatchWebhookRequest(
        req.user!.uid,
        targetHook,
        payload,
        'Manual connectivity test'
      );
      res.json({ outcome });
    } catch (err) {
      console.error('Test webhook error:', err);
      res.status(500).json({ error: 'Failed to dispatch test webhook.' });
    }
  });

  app.post('/api/webhooks/dispatch-scan', async (req: AuthenticatedRequest, res: Response) => {
    try {
      const body = (req.body ?? {}) as {
        webhooks?: Partial<WebhookDispatchTarget>[];
        scan?: Partial<ScanRecord>;
        findings?: { title?: string; severity?: Severity; module?: string; status?: string }[];
      };

      const hooks = (Array.isArray(body.webhooks) ? body.webhooks : []).slice(0, 10);
      const scan = body.scan;
      const rawFindings = Array.isArray(body.findings) ? body.findings : [];

      if (!scan || !scan.id || !scan.targetUrl || hooks.length === 0) {
        res.json({ outcomes: [] });
        return;
      }

      const criticalFindings = rawFindings.filter(
        (f) => f.status === 'issue' && f.severity === 'Critical'
      );
      const highFindings = rawFindings.filter(
        (f) => f.status === 'issue' && f.severity === 'High'
      );

      if (criticalFindings.length === 0 && highFindings.length === 0) {
        res.json({ outcomes: [] });
        return;
      }

      const outcomes = [];
      for (const h of hooks) {
        if (!h.id || !h.name || !h.url) continue;
        const threshold: 'Critical' | 'High' = h.minSeverity === 'Critical' ? 'Critical' : 'High';
        const matches =
          threshold === 'Critical'
            ? criticalFindings.length > 0
            : criticalFindings.length > 0 || highFindings.length > 0;
        if (!matches) continue;

        const targetHook: WebhookDispatchTarget = {
          id: String(h.id).slice(0, 128),
          name: String(h.name).slice(0, 80),
          url: String(h.url).slice(0, 2048),
          minSeverity: threshold,
          allowLocalLab: h.allowLocalLab === true,
          hmacSigned: h.hmacSigned !== false,
        };

        const flagged = (threshold === 'Critical'
          ? criticalFindings
          : [...criticalFindings, ...highFindings]
        )
          .slice(0, 20)
          .map((f) => ({
            title: String(f.title ?? 'Security Finding').slice(0, 200),
            severity: (f.severity ?? 'High') as Severity,
            module: String(f.module ?? 'Assessment').slice(0, 80),
          }));

        const triggerReason = `${criticalFindings.length} Critical, ${highFindings.length} High finding(s) detected`;
        const payload: AlertPayload = {
          event: 'scan.severity_alert',
          application: 'SafeLab',
          timestamp: new Date().toISOString(),
          triggerThreshold: threshold,
          summary: `SafeLab Alert: Scan ${scan.id} on ${scan.targetUrl} found ${triggerReason}.`,
          scan: {
            id: String(scan.id),
            targetUrl: String(scan.targetUrl),
            scanType: String(scan.scanType ?? 'complete'),
            securityScore: scan.securityScore ?? null,
            assessmentBand: scan.assessmentBand ?? null,
            severityCounts: {
              critical: Number(scan.criticalCount ?? criticalFindings.length),
              high: Number(scan.highCount ?? highFindings.length),
              medium: Number(scan.mediumCount ?? 0),
              low: Number(scan.lowCount ?? 0),
              informational: Number(scan.infoCount ?? 0),
            },
          },
          flaggedFindings: flagged,
        };

        const outcome = await dispatchWebhookRequest(
          req.user!.uid,
          targetHook,
          payload,
          triggerReason
        );
        outcomes.push(outcome);
      }

      res.json({ outcomes });
    } catch (err) {
      console.error('Webhook dispatch error:', err);
      res.status(500).json({ error: 'Failed to dispatch alert webhooks.' });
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

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`SafeLab server running on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Fatal server startup error:', err);
  process.exit(1);
});
