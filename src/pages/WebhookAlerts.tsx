import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertCircle,
  CheckCircle2,
  Plus,
  Send,
  ShieldCheck,
  Trash2,
  Webhook,
  X,
  XCircle,
} from 'lucide-react';
import { formatUserFacingError } from '../lib/firebase.ts';
import { api } from '../services/api.ts';
import { firestoreService } from '../services/firestoreService.ts';
import {
  formatDateTime,
  formatDuration,
  type WebhookDeliveryRecord,
  type WebhookRecord,
} from '../types.ts';
import { ConfirmDialog } from '../components/ConfirmDialog.tsx';

export function WebhookAlerts() {
  const [webhooks, setWebhooks] = useState<WebhookRecord[]>([]);
  const [deliveries, setDeliveries] = useState<WebhookDeliveryRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Form state
  const [name, setName] = useState('');
  const [url, setUrl] = useState('');
  const [hmacSigned, setHmacSigned] = useState(true);
  const [minSeverity, setMinSeverity] = useState<'Critical' | 'High'>('High');
  const [allowLocalLab, setAllowLocalLab] = useState(false);
  const [saving, setSaving] = useState(false);

  // Action states
  const [testingId, setTestingId] = useState<string | null>(null);
  const [pendingDelete, setPendingDelete] = useState<WebhookRecord | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [previewDelivery, setPreviewDelivery] = useState<WebhookDeliveryRecord | null>(null);

  const loadData = useCallback(async () => {
    try {
      const [hooks, logs] = await Promise.all([
        firestoreService.listWebhooks(),
        firestoreService.listWebhookDeliveries(50),
      ]);
      setWebhooks(hooks);
      setDeliveries(logs);
      setError(null);
    } catch (err) {
      setError(formatUserFacingError(err, 'Unable to load webhook configuration.'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setSaving(true);
    try {
      const validated = await api.validateTarget(url.trim(), allowLocalLab);
      await firestoreService.createWebhook({
        name: name.trim(),
        url: validated.normalizedUrl,
        minSeverity,
        allowLocalLab,
        hmacSigned,
      });
      setName('');
      setUrl('');
      setHmacSigned(true);
      setMinSeverity('High');
      setAllowLocalLab(false);
      setNotice('Webhook alert endpoint saved. It will trigger automatically when matching scans complete.');
      await loadData();
    } catch (err) {
      setError(formatUserFacingError(err, 'Failed to register webhook endpoint.'));
    } finally {
      setSaving(false);
    }
  };

  const handleToggleEnabled = async (hook: WebhookRecord) => {
    setError(null);
    try {
      await firestoreService.toggleWebhook(hook);
      await loadData();
    } catch (err) {
      setError(formatUserFacingError(err, 'Failed to update webhook.'));
    }
  };

  const handleSendTest = async (hook: WebhookRecord) => {
    setError(null);
    setNotice(null);
    setTestingId(hook.id);
    try {
      const { outcome } = await api.testWebhook(hook);
      await firestoreService.recordWebhookDelivery({
        ...outcome,
        scanId: null,
      });
      if (outcome.status === 'delivered') {
        setNotice(`Test delivery to "${hook.name}" succeeded (HTTP ${outcome.responseStatus}).`);
      } else {
        setError(`Test delivery to "${hook.name}" failed: ${outcome.errorMessage ?? 'No response'}`);
      }
      await loadData();
    } catch (err) {
      setError(formatUserFacingError(err, 'Test delivery failed.'));
    } finally {
      setTestingId(null);
    }
  };

  const handleConfirmDelete = async () => {
    if (!pendingDelete) return;
    setDeleting(true);
    try {
      await firestoreService.deleteWebhook(pendingDelete.id);
      setPendingDelete(null);
      await loadData();
    } catch (err) {
      setError(formatUserFacingError(err, 'Failed to delete webhook.'));
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-100">
          Webhook Alert Notifications
        </h1>
        <p className="mt-1 text-sm text-slate-400 max-w-3xl">
          Automatically dispatch signed JSON alert messages whenever a completed scan contains vulnerabilities rated as Critical or High severity. Outbound destinations are validated against private network and cloud metadata restrictions.
        </p>
      </div>

      {error && (
        <div role="alert" className="flex items-start gap-2.5 rounded-md border border-red-500/35 bg-red-500/10 p-4 text-sm text-red-300">
          <AlertCircle className="w-4 h-4 mt-0.5 shrink-0" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      {notice && (
        <div className="flex items-start gap-2.5 rounded-md border border-emerald-500/35 bg-emerald-500/10 p-4 text-sm text-emerald-300">
          <CheckCircle2 className="w-4 h-4 mt-0.5 shrink-0" aria-hidden="true" />
          <span>{notice}</span>
        </div>
      )}

      {/* Add Webhook Form */}
      <form onSubmit={handleCreate} className="rounded-lg border border-[#1f2a3e] bg-[#111827] p-6 space-y-5">
        <div className="flex items-center gap-2 text-slate-100">
          <Plus className="w-4 h-4 text-sky-400" aria-hidden="true" />
          <h2 className="text-base font-semibold">Add Notification Endpoint</h2>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label htmlFor="wh-name" className="block text-xs font-medium text-slate-300">
              Endpoint Name
            </label>
            <input
              id="wh-name"
              type="text"
              required
              maxLength={80}
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="SOC Alert Receiver"
              className="mt-1.5 w-full rounded-md border border-[#2a3852] bg-[#0b1120] px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
          </div>

          <div>
            <label htmlFor="wh-threshold" className="block text-xs font-medium text-slate-300">
              Trigger Threshold
            </label>
            <select
              id="wh-threshold"
              value={minSeverity}
              onChange={(e) => setMinSeverity(e.target.value as 'Critical' | 'High')}
              className="mt-1.5 w-full rounded-md border border-[#2a3852] bg-[#0b1120] px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
            >
              <option value="High">Critical or High findings</option>
              <option value="Critical">Critical findings only</option>
            </select>
          </div>

          <div className="md:col-span-2">
            <label htmlFor="wh-url" className="block text-xs font-medium text-slate-300">
              Webhook Destination URL
            </label>
            <input
              id="wh-url"
              type="url"
              required
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://hooks.example.com/safelab-alerts"
              className="mt-1.5 w-full rounded-md border border-[#2a3852] bg-[#0b1120] px-3 py-2 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
          </div>
        </div>

        <div className="space-y-3 pt-3 border-t border-[#1f2a3e]">
          <label className="flex items-start gap-2.5 text-xs text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={hmacSigned}
              onChange={(e) => setHmacSigned(e.target.checked)}
              className="mt-0.5 h-4 w-4 accent-sky-500 rounded"
            />
            <span className="flex items-start gap-1.5">
              <ShieldCheck className="w-3.5 h-3.5 mt-0.5 text-sky-400 shrink-0" aria-hidden="true" />
              <span>
                Sign requests with server-derived HMAC-SHA256 (<span className="font-mono">X-SafeLab-Signature</span>). Signing keys are derived on the server and no plaintext secrets are stored in Cloud Firestore.
              </span>
            </span>
          </label>

          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <label className="flex items-start gap-2.5 text-xs text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={allowLocalLab}
                onChange={(e) => setAllowLocalLab(e.target.checked)}
                className="mt-0.5 h-4 w-4 accent-sky-500 rounded"
              />
              <span>Allow loopback receiver (<span className="font-mono">localhost</span>) for local lab testing</span>
            </label>

            <button
              type="submit"
              disabled={saving}
              className="inline-flex items-center justify-center gap-2 px-4 py-2 text-sm font-medium text-white bg-sky-600 hover:bg-sky-500 rounded-md transition-colors cursor-pointer disabled:opacity-60 whitespace-nowrap"
            >
              <Plus className="w-4 h-4" aria-hidden="true" />
              {saving ? 'Validating & Saving...' : 'Add Webhook'}
            </button>
          </div>
        </div>
      </form>

      {/* Configured Webhooks */}
      <section className="rounded-lg border border-[#1f2a3e] bg-[#111827]">
        <div className="px-6 py-4 border-b border-[#1f2a3e] flex items-center justify-between">
          <h2 className="text-base font-semibold text-slate-100">Configured Endpoints</h2>
          <span className="font-mono text-xs text-slate-400 tabular-nums">{webhooks.length} total</span>
        </div>

        {loading ? (
          <div className="p-6 space-y-3">
            <div className="h-14 bg-[#162033] rounded animate-pulse" />
          </div>
        ) : webhooks.length === 0 ? (
          <div className="px-6 py-10 text-center space-y-2">
            <Webhook className="w-7 h-7 text-slate-500 mx-auto" aria-hidden="true" />
            <p className="text-sm font-medium text-slate-200">No webhook endpoints configured</p>
            <p className="text-xs text-slate-400">
              Add an endpoint above to receive automated notifications when Critical or High findings are recorded.
            </p>
          </div>
        ) : (
          <div className="divide-y divide-[#1f2a3e]">
            {webhooks.map((hook) => (
              <div
                key={hook.id}
                className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 px-6 py-4"
              >
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                    <span className="text-sm font-medium text-slate-100">{hook.name}</span>
                    <span className="text-slate-600" aria-hidden="true">·</span>
                    <span className="text-xs text-slate-300">
                      {hook.minSeverity === 'Critical' ? 'Critical only' : 'Critical & High'}
                    </span>
                    {hook.hmacSigned && (
                      <>
                        <span className="text-slate-600" aria-hidden="true">·</span>
                        <span className="text-xs text-sky-400">HMAC signed</span>
                      </>
                    )}
                    <span className="text-slate-600" aria-hidden="true">·</span>
                    <span className={`text-xs ${hook.enabled ? 'text-emerald-400' : 'text-slate-500'}`}>
                      {hook.enabled ? 'Enabled' : 'Paused'}
                    </span>
                  </div>
                  <p className="font-mono text-xs text-slate-400 break-all">{hook.url}</p>
                  <p className="text-[11px] text-slate-500 tabular-nums">
                    Last triggered: {formatDateTime(hook.lastTriggeredAt)}
                    {hook.lastStatusCode !== null ? ` · HTTP ${hook.lastStatusCode}` : ''}
                  </p>
                </div>

                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => void handleToggleEnabled(hook)}
                    className="px-3 py-1.5 text-xs font-medium text-slate-300 border border-[#2a3852] hover:bg-[#162033] rounded-md cursor-pointer whitespace-nowrap"
                  >
                    {hook.enabled ? 'Pause' : 'Enable'}
                  </button>
                  <button
                    type="button"
                    disabled={testingId === hook.id}
                    onClick={() => void handleSendTest(hook)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-sky-300 border border-sky-500/35 hover:bg-sky-500/10 rounded-md cursor-pointer disabled:opacity-60 whitespace-nowrap"
                  >
                    <Send className="w-3.5 h-3.5" aria-hidden="true" />
                    {testingId === hook.id ? 'Sending...' : 'Send Test'}
                  </button>
                  <button
                    type="button"
                    onClick={() => setPendingDelete(hook)}
                    className="p-1.5 text-slate-400 hover:text-red-400 cursor-pointer"
                    aria-label={`Delete webhook ${hook.name}`}
                  >
                    <Trash2 className="w-4 h-4" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Delivery Log */}
      <section className="rounded-lg border border-[#1f2a3e] bg-[#111827] overflow-hidden">
        <div className="px-6 py-4 border-b border-[#1f2a3e]">
          <h2 className="text-base font-semibold text-slate-100">Alert Delivery Log</h2>
          <p className="mt-0.5 text-xs text-slate-400">
            Audit trail of automatic Critical/High alerts and manual connectivity tests stored in Cloud Firestore.
          </p>
        </div>

        {deliveries.length === 0 ? (
          <div className="px-6 py-8 text-center text-xs text-slate-400">
            No webhook deliveries recorded yet.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm text-left border-collapse">
              <thead>
                <tr className="border-b border-[#1f2a3e] text-xs font-medium text-slate-400">
                  <th className="py-3 px-6">Time</th>
                  <th className="py-3 px-4">Endpoint</th>
                  <th className="py-3 px-4">Trigger</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-4 text-right">HTTP</th>
                  <th className="py-3 px-6 text-right">Payload</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1f2a3e] text-xs">
                {deliveries.map((d) => (
                  <tr key={d.id} className="hover:bg-[#162033]/60">
                    <td className="py-3 px-6 text-slate-400 whitespace-nowrap tabular-nums">
                      {formatDateTime(d.createdAt)}
                    </td>
                    <td className="py-3 px-4 font-medium text-slate-200 whitespace-nowrap">
                      {d.webhookName}
                    </td>
                    <td className="py-3 px-4 text-slate-300">
                      <p>{d.triggerReason}</p>
                      {d.scanId && (
                        <Link
                          to={`/scans/${d.scanId}`}
                          className="font-mono text-[11px] text-sky-400 hover:underline"
                        >
                          {d.scanId}
                        </Link>
                      )}
                      {d.errorMessage && (
                        <p className="text-[11px] text-red-400 mt-0.5">{d.errorMessage}</p>
                      )}
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      {d.status === 'delivered' ? (
                        <span className="inline-flex items-center gap-1 text-emerald-400">
                          <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                          Delivered
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-red-400">
                          <XCircle className="w-3.5 h-3.5" aria-hidden="true" />
                          Failed
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-4 text-right font-mono text-slate-300 tabular-nums whitespace-nowrap">
                      {d.responseStatus ?? '—'}
                      {d.durationMs !== null ? ` · ${formatDuration(d.durationMs)}` : ''}
                    </td>
                    <td className="py-3 px-6 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => setPreviewDelivery(d)}
                        className="text-sky-400 hover:text-sky-300 font-medium cursor-pointer"
                      >
                        Inspect JSON
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* JSON Payload Preview Modal */}
      {previewDelivery && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/75 p-4"
          role="dialog"
          aria-modal="true"
          aria-label="Webhook payload JSON"
        >
          <div className="w-full max-w-2xl rounded-lg border border-[#1f2a3e] bg-[#111827] overflow-hidden">
            <div className="flex items-center justify-between px-5 py-4 border-b border-[#1f2a3e]">
              <h3 className="text-sm font-semibold text-slate-100">
                Alert Payload — {previewDelivery.webhookName}
              </h3>
              <button
                type="button"
                onClick={() => setPreviewDelivery(null)}
                className="text-slate-400 hover:text-slate-100 cursor-pointer"
                aria-label="Close modal"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <pre className="p-5 font-mono text-xs text-sky-200 bg-[#0b1120] overflow-auto max-h-[60vh] leading-relaxed">
              {(() => {
                try {
                  return JSON.stringify(JSON.parse(previewDelivery.payloadPreview), null, 2);
                } catch {
                  return previewDelivery.payloadPreview;
                }
              })()}
            </pre>
          </div>
        </div>
      )}

      <ConfirmDialog
        open={pendingDelete !== null}
        title="Delete webhook endpoint?"
        description={
          pendingDelete
            ? `Remove "${pendingDelete.name}" from Cloud Firestore? Existing delivery audit logs will remain preserved.`
            : ''
        }
        confirmLabel="Delete Webhook"
        destructive
        busy={deleting}
        onConfirm={handleConfirmDelete}
        onCancel={() => setPendingDelete(null)}
      />
    </div>
  );
}
