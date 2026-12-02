import { useCallback, useEffect, useState } from 'react';
import {
  BellRing,
  CheckCircle2,
  ClipboardList,
  Cpu,
  MessageSquareCode,
  Plus,
  RefreshCw,
  Send,
  Trash2,
} from 'lucide-react';
import { api } from '../api';
import type {
  AuditLogItem,
  AuthUser,
  CaptureStatusInfo,
  FeedbackItem,
  WebhookItem,
} from '../types';

interface Props {
  authUser: AuthUser | null;
  onRequireLogin: () => void;
}

export function GovernanceConsole({ authUser, onRequireLogin }: Props) {
  const [capture, setCapture] = useState<CaptureStatusInfo | null>(null);
  const [webhooks, setWebhooks] = useState<WebhookItem[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogItem[]>([]);
  const [feedback, setFeedback] = useState<FeedbackItem[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const [whName, setWhName] = useState('SOC Slack Channel');
  const [whProvider, setWhProvider] = useState<'slack' | 'discord' | 'generic'>('slack');
  const [whUrl, setWhUrl] = useState('https://hooks.slack.com/services/T000/B000/XXXX');
  const [whSeverity, setWhSeverity] = useState<'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'>('CRITICAL');

  const loadAll = useCallback(async () => {
    try {
      const [cap, wh, logs, fb] = await Promise.all([
        api.getCaptureStatus(),
        api.listWebhooks(),
        api.getAuditLogs(),
        api.listFeedback(),
      ]);
      setCapture(cap);
      setWebhooks(wh.webhooks);
      setAuditLogs(logs.logs);
      setFeedback(fb.items);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load governance state');
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleCreateWebhook = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setStatusMsg(null);
    try {
      await api.createWebhook({ name: whName, provider: whProvider, url: whUrl, min_severity: whSeverity });
      setStatusMsg('SOAR webhook registered.');
      void loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create webhook');
    }
  };

  const handleDeleteWebhook = async (id: number) => {
    setError(null);
    try {
      await api.deleteWebhook(id);
      void loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Delete failed');
    }
  };

  const handleTestWebhook = async (id: number) => {
    setError(null);
    setStatusMsg(null);
    try {
      const res = await api.testWebhook(id);
      setStatusMsg(`Webhook test responded HTTP ${res.status_code} (${res.ok ? 'OK' : 'Non-2xx'}).`);
      void loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Webhook test failed');
    }
  };

  return (
    <div className="space-y-6">
      {!authUser && (
        <div className="nat-card flex flex-wrap items-center justify-between gap-3 rounded-xl p-4">
          <div className="text-xs nat-text-secondary">
            Viewing in read-only monitor mode. Sign in as <strong className="nat-text">admin</strong> to add or test SOAR webhooks.
          </div>
          <button
            onClick={onRequireLogin}
            className="rounded-lg px-3 py-1.5 text-xs font-semibold text-white cursor-pointer"
            style={{ backgroundColor: 'var(--accent-primary)' }}
          >
            Sign In
          </button>
        </div>
      )}

      {error && (
        <div className="rounded-xl border border-rose-600/30 bg-rose-500/10 p-3 text-xs text-rose-700 dark:text-rose-300">
          {error}
        </div>
      )}
      {statusMsg && (
        <div className="rounded-xl border border-emerald-600/30 bg-emerald-500/10 p-3 text-xs text-emerald-800 dark:text-emerald-200 flex items-center gap-2">
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          {statusMsg}
        </div>
      )}

      {/* Top Row: SOAR Webhooks + Packet Capture Bridge */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        <div className="nat-card rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-semibold nat-text flex items-center gap-2">
                <BellRing className="h-4 w-4 text-emerald-700" />
                SOAR Alert Webhooks (Slack / Discord / SIEM)
              </h3>
              <p className="text-xs nat-text-muted">
                Dispatches real-time JSON alerts automatically when critical IPS drops occur
              </p>
            </div>
            <button
              onClick={() => void loadAll()}
              className="nat-subtle rounded-lg p-1.5 nat-text-secondary hover:opacity-80 cursor-pointer"
            >
              <RefreshCw className="h-4 w-4" />
            </button>
          </div>

          <div className="space-y-2 max-h-52 overflow-y-auto pr-1">
            {webhooks.length === 0 ? (
              <div className="nat-elevated rounded-lg p-3 text-xs nat-text-muted">
                No SOAR webhooks configured yet. Add one below.
              </div>
            ) : (
              webhooks.map((w) => (
                <div key={w.id} className="nat-elevated flex items-center justify-between gap-2 rounded-lg p-3">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 text-xs font-semibold nat-text">
                      <span>{w.name}</span>
                      <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10px] uppercase text-emerald-800 dark:text-emerald-300">
                        {w.provider}
                      </span>
                      <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] text-amber-800 dark:text-amber-300">
                        ≥ {w.min_severity}
                      </span>
                    </div>
                    <div className="truncate font-mono text-[11px] nat-text-muted mt-0.5">{w.url}</div>
                  </div>
                  <div className="flex items-center gap-1.5 shrink-0">
                    <button
                      onClick={() => void handleTestWebhook(w.id)}
                      title="Send test payload"
                      className="nat-subtle rounded p-1.5 nat-text-secondary hover:text-emerald-700 cursor-pointer"
                    >
                      <Send className="h-3.5 w-3.5" />
                    </button>
                    <button
                      onClick={() => void handleDeleteWebhook(w.id)}
                      title="Delete webhook"
                      className="nat-subtle rounded p-1.5 nat-text-secondary hover:text-rose-600 cursor-pointer"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
              ))
            )}
          </div>

          <form onSubmit={handleCreateWebhook} className="border-t pt-3 space-y-2.5" style={{ borderColor: 'var(--border-soft)' }}>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
              <input
                type="text"
                value={whName}
                onChange={(e) => setWhName(e.target.value)}
                placeholder="Name"
                className="nat-subtle rounded-lg px-2.5 py-1.5 text-xs nat-text focus:outline-none"
                required
              />
              <select
                value={whProvider}
                onChange={(e) => setWhProvider(e.target.value as 'slack' | 'discord' | 'generic')}
                className="nat-subtle rounded-lg px-2.5 py-1.5 text-xs nat-text focus:outline-none"
              >
                <option value="slack">Slack</option>
                <option value="discord">Discord</option>
                <option value="generic">Generic JSON</option>
              </select>
              <select
                value={whSeverity}
                onChange={(e) => setWhSeverity(e.target.value as 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW')}
                className="nat-subtle rounded-lg px-2.5 py-1.5 text-xs nat-text focus:outline-none"
              >
                <option value="CRITICAL">Min: CRITICAL</option>
                <option value="HIGH">Min: HIGH</option>
                <option value="MEDIUM">Min: MEDIUM</option>
                <option value="LOW">Min: LOW</option>
              </select>
            </div>
            <div className="flex gap-2">
              <input
                type="url"
                value={whUrl}
                onChange={(e) => setWhUrl(e.target.value)}
                placeholder="https://..."
                className="nat-subtle flex-1 rounded-lg px-2.5 py-1.5 font-mono text-xs nat-text focus:outline-none"
                required
              />
              <button
                type="submit"
                className="inline-flex items-center gap-1 rounded-lg px-3.5 py-1.5 text-xs font-semibold text-white cursor-pointer"
                style={{ backgroundColor: 'var(--accent-primary)' }}
              >
                <Plus className="h-3.5 w-3.5" /> Add
              </button>
            </div>
          </form>
        </div>

        {/* Host Capture & Sensor Capability Bridge */}
        <div className="nat-card rounded-xl p-5 space-y-4">
          <div>
            <h3 className="text-sm font-semibold nat-text flex items-center gap-2">
              <Cpu className="h-4 w-4 text-emerald-700" />
              Packet Capture & Suricata Sensor Bridge
            </h3>
            <p className="text-xs nat-text-muted">
              Host network interface capabilities, live `eve.json` tailer status, and Docker sensor readiness
            </p>
          </div>

          {capture && (
            <div className="space-y-3 text-xs">
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
                <div className="nat-elevated rounded-lg p-3">
                  <div className="nat-text-muted">Platform</div>
                  <div className="mt-1 font-semibold nat-text">{capture.platform}</div>
                </div>
                <div className="nat-elevated rounded-lg p-3">
                  <div className="nat-text-muted">Raw Socket</div>
                  <div className={`mt-1 font-semibold ${capture.raw_socket_capable ? 'text-emerald-700' : 'text-amber-700'}`}>
                    {capture.raw_socket_capable ? 'Capable' : 'Restricted'}
                  </div>
                </div>
                <div className="nat-elevated rounded-lg p-3">
                  <div className="nat-text-muted">Preferred NIC</div>
                  <div className="mt-1 font-mono font-semibold nat-text truncate">{capture.preferred_interface}</div>
                </div>
              </div>

              <div className="nat-elevated rounded-lg p-3">
                <div className="font-semibold nat-text mb-1">Active Telemetry Mode</div>
                <div className="nat-text-secondary">{capture.detail}</div>
              </div>

              <div>
                <div className="font-semibold nat-text-secondary mb-1.5">Discovered Interfaces</div>
                <div className="flex flex-wrap gap-1.5">
                  {capture.interfaces.map((iface) => (
                    <span key={iface} className="nat-subtle rounded-md px-2 py-0.5 font-mono text-[11px] nat-text">
                      {iface}
                    </span>
                  ))}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Bottom Row: Analyst Feedback Queue + Audit Log */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        <div className="nat-card rounded-xl p-5">
          <h3 className="text-sm font-semibold nat-text mb-1 flex items-center gap-2">
            <MessageSquareCode className="h-4 w-4 text-emerald-700" />
            Analyst Feedback & Relabeling Queue
          </h3>
          <p className="text-xs nat-text-muted mb-3">
            Confirmed verdicts and false-positive corrections submitted by SOC analysts
          </p>
          <div className="space-y-2 max-h-72 overflow-y-auto pr-1">
            {feedback.length === 0 ? (
              <div className="nat-elevated rounded-lg p-4 text-xs nat-text-muted">
                No feedback entries yet. Expand any alert in Threat Monitor to confirm or flag a false positive.
              </div>
            ) : (
              feedback.map((fb) => (
                <div key={fb.id} className="nat-elevated rounded-lg p-3 text-xs flex items-center justify-between gap-2">
                  <div>
                    <div className="flex items-center gap-2">
                      <span
                        className={`rounded px-1.5 py-0.5 text-[10px] font-bold ${
                          fb.verdict === 'FALSE_POSITIVE'
                            ? 'bg-amber-500/15 text-amber-800 dark:text-amber-300'
                            : 'bg-emerald-500/15 text-emerald-800 dark:text-emerald-300'
                        }`}
                      >
                        {fb.verdict}
                      </span>
                      <span className="font-semibold nat-text">Alert #{fb.alert_id} → {fb.corrected_class}</span>
                    </div>
                    {fb.notes && <div className="mt-1 nat-text-muted">{fb.notes}</div>}
                  </div>
                  <div className="text-right font-mono text-[10px] nat-text-muted">
                    <div>by {fb.reviewer}</div>
                    <div>{fb.created_at.slice(0, 19).replace('T', ' ')}</div>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        <div className="nat-card rounded-xl p-5">
          <h3 className="text-sm font-semibold nat-text mb-1 flex items-center gap-2">
            <ClipboardList className="h-4 w-4 text-emerald-700" />
            Immutable SOC Audit Log
          </h3>
          <p className="text-xs nat-text-muted mb-3">
            Tracks IPS toggles, IP quarantines, Suricata rule updates, and model retraining
          </p>
          <div className="space-y-2 max-h-72 overflow-y-auto pr-1">
            {auditLogs.length === 0 ? (
              <div className="nat-elevated rounded-lg p-4 text-xs nat-text-muted">No audit events recorded yet.</div>
            ) : (
              auditLogs.map((log) => (
                <div key={log.id} className="nat-elevated rounded-lg p-2.5 text-xs flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-[10px] font-bold uppercase px-1.5 py-0.5 rounded bg-slate-500/15 nat-text">
                        {log.action}
                      </span>
                      <span className="font-semibold nat-text truncate">{log.target}</span>
                    </div>
                    <div className="text-[11px] nat-text-muted truncate mt-0.5">
                      {log.actor} ({log.role}) · {log.details}
                    </div>
                  </div>
                  <span className="font-mono text-[10px] nat-text-muted shrink-0">
                    {log.timestamp.slice(11, 19)}
                  </span>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
