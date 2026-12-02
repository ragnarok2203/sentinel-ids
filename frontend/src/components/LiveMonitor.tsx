import { useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Ban,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Cpu,
  Download,
  Flame,
  Globe2,
  Layers,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  ThumbsDown,
  ThumbsUp,
  Trash2,
  Zap,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../api';
import type { AlertItem, DashboardOverview } from '../types';

interface Props {
  overview: DashboardOverview;
  liveEvents: AlertItem[];
  onRefresh: () => void;
  theme: 'natural' | 'charcoal';
}

const SEV_STYLE: Record<string, string> = {
  CRITICAL: 'bg-rose-500/12 text-rose-700 dark:text-rose-300 border-rose-600/30',
  HIGH: 'bg-amber-500/12 text-amber-800 dark:text-amber-300 border-amber-600/30',
  MEDIUM: 'bg-teal-500/12 text-teal-800 dark:text-teal-300 border-teal-600/30',
  LOW: 'bg-emerald-500/12 text-emerald-800 dark:text-emerald-300 border-emerald-600/30',
};

const BAR_COLORS = ['#1b6b56', '#c2410c', '#b45309', '#0f766e', '#4f46e5', '#65a30d'];

export function LiveMonitor({ overview, liveEvents, onRefresh, theme }: Props) {
  const [simulating, setSimulating] = useState<string | null>(null);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [feedMode, setFeedMode] = useState<'stream' | 'grouped'>('stream');
  const [togglingIPS, setTogglingIPS] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [feedbackNotice, setFeedbackNotice] = useState<string | null>(null);

  const recentById = new Map<number, AlertItem>();
  for (const r of overview.recent_alerts) {
    if (r.id !== undefined) recentById.set(r.id, r);
  }

  const seenIds = new Set<number>();
  const mergedAlerts: AlertItem[] = [];
  for (const item of [...liveEvents, ...overview.recent_alerts]) {
    if (item.attack_class === 'BENIGN') continue;
    if (item.id !== undefined) {
      if (seenIds.has(item.id)) continue;
      seenIds.add(item.id);
      mergedAlerts.push(recentById.get(item.id) ?? item);
    } else {
      mergedAlerts.push(item);
    }
    if (mergedAlerts.length >= 30) break;
  }

  const handleSimulate = async (scenario: string) => {
    setSimulating(scenario);
    setActionError(null);
    try {
      await api.simulateAttack(scenario, 4);
      onRefresh();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Simulation failed');
    } finally {
      setSimulating(null);
    }
  };

  const handleToggleIPS = async () => {
    setTogglingIPS(true);
    setActionError(null);
    try {
      await api.toggleIPS(!overview.kpis.ips_auto_block);
      onRefresh();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to toggle IPS mode');
    } finally {
      setTogglingIPS(false);
    }
  };

  const handleAck = async (id?: number) => {
    if (!id) return;
    setActionError(null);
    try {
      await api.acknowledgeAlert(id);
      onRefresh();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to acknowledge alert');
    }
  };

  const handleFeedback = async (alert: AlertItem, verdict: 'CONFIRMED' | 'FALSE_POSITIVE') => {
    if (!alert.id) return;
    setActionError(null);
    setFeedbackNotice(null);
    try {
      const corrected = verdict === 'FALSE_POSITIVE' ? 'BENIGN' : alert.attack_class;
      await api.submitFeedback(alert.id, verdict, corrected, 'Marked from Live Threat Monitor');
      setFeedbackNotice(`Alert #${alert.id} marked ${verdict} (${corrected}).`);
      onRefresh();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to submit feedback');
    }
  };

  const handleUnblock = async (ip: string) => {
    setActionError(null);
    try {
      await api.unblockIP(ip);
      onRefresh();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to unblock IP');
    }
  };

  const { kpis } = overview;
  const gridColor = theme === 'natural' ? '#e4e8e1' : '#29322f';
  const axisColor = theme === 'natural' ? '#6b7671' : '#8d9a94';
  const tooltipStyle = {
    backgroundColor: theme === 'natural' ? '#ffffff' : '#1b211f',
    borderColor: theme === 'natural' ? '#d5dcd2' : '#36413d',
    borderRadius: 10,
    color: theme === 'natural' ? '#18211e' : '#edf1ef',
    fontSize: 12,
  };

  return (
    <div className="space-y-6">
      {actionError && (
        <div className="rounded-xl border border-rose-600/30 bg-rose-500/10 p-3 text-xs text-rose-700 dark:text-rose-300">
          {actionError}
        </div>
      )}
      {feedbackNotice && (
        <div className="rounded-xl border border-emerald-600/30 bg-emerald-500/10 p-3 text-xs text-emerald-800 dark:text-emerald-200">
          {feedbackNotice}
        </div>
      )}

      {/* KPI Grid */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-5">
        <div className="nat-card rounded-xl p-4">
          <div className="flex items-center justify-between text-xs font-medium nat-text-muted">
            <span>Stacking Accuracy</span>
            <Cpu className="h-4 w-4 text-emerald-700" />
          </div>
          <div className="mt-2 text-2xl font-bold nat-text tabular-nums">
            {(kpis.stacking_accuracy * 100).toFixed(2)}%
          </div>
          <div className="mt-1 text-xs text-emerald-700 dark:text-emerald-400 tabular-nums">
            TPR {(kpis.stacking_tpr * 100).toFixed(1)}% · FPR {(kpis.stacking_fpr * 100).toFixed(2)}%
          </div>
        </div>

        <div className="nat-card rounded-xl p-4">
          <div className="flex items-center justify-between text-xs font-medium nat-text-muted">
            <span>Threats Detected</span>
            <ShieldAlert className="h-4 w-4 text-amber-700" />
          </div>
          <div className="mt-2 text-2xl font-bold nat-text tabular-nums">{kpis.total_alerts}</div>
          <div className="mt-1 text-xs text-rose-700 dark:text-rose-400 tabular-nums">
            {kpis.critical_alerts} critical severity
          </div>
        </div>

        <div className="nat-card rounded-xl p-4">
          <div className="flex items-center justify-between text-xs font-medium nat-text-muted">
            <span>Packets Inspected</span>
            <Activity className="h-4 w-4 text-teal-700" />
          </div>
          <div className="mt-2 text-2xl font-bold nat-text tabular-nums">
            {kpis.packets_inspected.toLocaleString()}
          </div>
          <div className="mt-1 text-xs nat-text-muted tabular-nums">
            {kpis.packets_dropped.toLocaleString()} malicious pkts dropped
          </div>
        </div>

        <div className="nat-card rounded-xl p-4">
          <div className="flex items-center justify-between text-xs font-medium nat-text-muted">
            <span>IPS Blocklist</span>
            <Ban className="h-4 w-4 text-rose-700" />
          </div>
          <div className="mt-2 text-2xl font-bold nat-text tabular-nums">{kpis.blocked_ips}</div>
          <div className="mt-1 text-xs nat-text-muted">Active quarantined hosts</div>
        </div>

        <div className="nat-card rounded-xl p-4 flex flex-col justify-between">
          <div className="flex items-center justify-between text-xs font-medium nat-text-muted">
            <span>Active IPS Mitigation</span>
            {kpis.ips_auto_block ? (
              <ShieldCheck className="h-4 w-4 text-emerald-700" />
            ) : (
              <AlertTriangle className="h-4 w-4 text-amber-700" />
            )}
          </div>
          <button
            onClick={handleToggleIPS}
            disabled={togglingIPS}
            className={`mt-2 w-full rounded-lg border px-3 py-2 text-xs font-semibold transition cursor-pointer ${
              kpis.ips_auto_block
                ? 'border-emerald-700/30 bg-emerald-500/12 text-emerald-800 dark:text-emerald-300 hover:bg-emerald-500/20'
                : 'border-amber-700/30 bg-amber-500/12 text-amber-800 dark:text-amber-300 hover:bg-amber-500/20'
            }`}
          >
            {kpis.ips_auto_block ? 'IPS AUTO-DROP: ON' : 'IDS MONITOR ONLY'}
          </button>
        </div>
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <div className="nat-card lg:col-span-2 rounded-xl p-5">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-semibold nat-text">Real-Time Traffic & Intrusion Telemetry</h3>
              <p className="text-xs nat-text-muted">Benign vs malicious flows processed by Hybrid Suricata + ML Engine</p>
            </div>
            <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-500/10 px-2.5 py-1 text-xs font-medium text-emerald-700 dark:text-emerald-300">
              <span className="h-2 w-2 rounded-full bg-emerald-600 animate-pulse" /> Live Stream
            </span>
          </div>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={overview.timeline}>
                <defs>
                  <linearGradient id="gradBenign" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#1b6b56" stopOpacity={0.28} />
                    <stop offset="95%" stopColor="#1b6b56" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="gradAttack" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#c2410c" stopOpacity={0.32} />
                    <stop offset="95%" stopColor="#c2410c" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke={gridColor} />
                <XAxis dataKey="time" stroke={axisColor} fontSize={11} />
                <YAxis stroke={axisColor} fontSize={11} />
                <Tooltip contentStyle={tooltipStyle} />
                <Area type="monotone" dataKey="benign_flows" name="Benign Flows" stroke="#1b6b56" strokeWidth={2} fill="url(#gradBenign)" />
                <Area type="monotone" dataKey="attack_flows" name="Attack Flows" stroke="#c2410c" strokeWidth={2} fill="url(#gradAttack)" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="nat-card rounded-xl p-5">
          <h3 className="text-sm font-semibold nat-text">Threat Vector Distribution</h3>
          <p className="text-xs nat-text-muted mb-4">Detected classes persisted in SQLite telemetry store</p>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={overview.attack_breakdown} layout="vertical" margin={{ left: 10, right: 16 }}>
                <CartesianGrid strokeDasharray="3 3" stroke={gridColor} horizontal={false} />
                <XAxis type="number" stroke={axisColor} fontSize={11} />
                <YAxis type="category" dataKey="name" stroke={axisColor} fontSize={11} width={92} />
                <Tooltip contentStyle={tooltipStyle} />
                <Bar dataKey="value" name="Alerts" radius={[0, 5, 5, 0]}>
                  {overview.attack_breakdown.map((_entry, idx) => (
                    <Cell key={idx} fill={BAR_COLORS[idx % BAR_COLORS.length]} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Attack Simulator Control Deck */}
      <div className="nat-card rounded-xl p-5">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
          <div className="flex items-center gap-2">
            <Flame className="h-4 w-4 text-amber-700" />
            <h3 className="text-sm font-semibold nat-text">Live Cyber Attack Simulator</h3>
          </div>
          <span className="text-xs nat-text-muted">
            Replays hping3 / nmap / hydra / C2 / Zero-Day flows directly through Suricata + Stacking ML
          </span>
        </div>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {overview.scenarios.map((sc) => (
            <button
              key={sc.key}
              onClick={() => handleSimulate(sc.key)}
              disabled={simulating !== null}
              className="nat-elevated group flex flex-col justify-between rounded-lg p-3 text-left transition hover:border-emerald-700/40 cursor-pointer disabled:opacity-50"
            >
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold nat-text group-hover:text-emerald-700 dark:group-hover:text-emerald-300">
                  {sc.label}
                </span>
                <Zap className={`h-3.5 w-3.5 ${simulating === sc.key ? 'text-amber-600 animate-spin' : 'text-amber-700'}`} />
              </div>
              <div className="mt-2 flex items-center gap-1.5 font-mono text-[10px] nat-text-muted truncate">
                <Terminal className="h-3 w-3 shrink-0" />
                <span className="truncate">{sc.command}</span>
              </div>
            </button>
          ))}
        </div>
      </div>

      {/* Bottom Split: Alert Feed + Blocklist */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <div className="nat-card xl:col-span-2 rounded-xl p-5">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
            <h3 className="text-sm font-semibold nat-text">Hybrid Detection Feed (Suricata + ML Stacking)</h3>
            <div className="flex items-center gap-2 text-xs">
              <div className="nat-subtle inline-flex rounded-lg p-0.5">
                <button
                  onClick={() => setFeedMode('stream')}
                  className={`rounded-md px-2.5 py-1 text-[11px] font-medium cursor-pointer ${
                    feedMode === 'stream' ? 'bg-white dark:bg-slate-800 nat-text shadow-xs' : 'nat-text-muted'
                  }`}
                >
                  Chronological
                </button>
                <button
                  onClick={() => setFeedMode('grouped')}
                  className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 text-[11px] font-medium cursor-pointer ${
                    feedMode === 'grouped' ? 'bg-white dark:bg-slate-800 nat-text shadow-xs' : 'nat-text-muted'
                  }`}
                >
                  <Layers className="h-3 w-3" /> Grouped Bursts
                </button>
              </div>

              <a
                href="/api/export/alerts.csv"
                className="nat-subtle inline-flex items-center gap-1 rounded-lg px-2.5 py-1 text-[11px] font-medium nat-text-secondary hover:opacity-80"
              >
                <Download className="h-3 w-3" /> Export CSV
              </a>
            </div>
          </div>

          {feedMode === 'grouped' ? (
            <div className="space-y-2 max-h-[460px] overflow-y-auto pr-1">
              {(overview.burst_groups || []).map((g, idx) => (
                <div key={`${g.src_ip}-${g.attack_class}-${idx}`} className="nat-elevated rounded-lg p-3 flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2.5">
                    <span className={`rounded border px-2 py-0.5 text-[10px] font-bold uppercase ${SEV_STYLE[g.severity] || SEV_STYLE.LOW}`}>
                      {g.severity}
                    </span>
                    <span className="text-sm font-semibold nat-text">{g.attack_class}</span>
                    <span className="font-mono text-xs text-emerald-800 dark:text-emerald-300">{g.src_ip}</span>
                    <span className="nat-subtle inline-flex items-center gap-1 rounded px-2 py-0.5 text-[10px] nat-text-secondary">
                      <Globe2 className="h-3 w-3" /> {g.intel.country} · {g.intel.asn} ({g.intel.tag})
                    </span>
                  </div>
                  <div className="text-xs font-mono font-semibold nat-text tabular-nums">
                    {g.count} events
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div className="space-y-2.5 max-h-[460px] overflow-y-auto pr-1">
              {mergedAlerts.map((alert, i) => {
                const key = `${alert.id ?? 'ws'}-${alert.timestamp}-${i}`;
                const isOpen = expandedId === key;
                return (
                  <div key={key} className="nat-elevated rounded-lg p-3 transition">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className={`rounded border px-2 py-0.5 text-[10px] font-bold uppercase ${SEV_STYLE[alert.severity] || SEV_STYLE.LOW}`}>
                          {alert.severity}
                        </span>
                        <span className="text-sm font-semibold nat-text">{alert.attack_class}</span>
                        <span className="font-mono text-xs text-emerald-800 dark:text-emerald-300 tabular-nums">
                          {alert.src_ip}:{alert.src_port} → {alert.dst_ip}:{alert.dst_port}
                        </span>
                        {alert.intel && (
                          <span className="nat-subtle rounded px-1.5 py-0.5 text-[10px] nat-text-muted">
                            {alert.intel.country} · Risk {alert.intel.risk}
                          </span>
                        )}
                      </div>
                      <div className="flex items-center gap-2">
                        <span className="nat-subtle rounded px-2 py-0.5 text-[11px] font-medium nat-text-secondary tabular-nums">
                          Conf {(alert.confidence * 100).toFixed(1)}%
                        </span>
                        <span
                          className={`rounded px-2 py-0.5 text-[11px] font-semibold ${
                            alert.mitigation_action.includes('DROPPED')
                              ? 'bg-rose-500/12 text-rose-700 dark:text-rose-300'
                              : 'bg-amber-500/12 text-amber-800 dark:text-amber-300'
                          }`}
                        >
                          {alert.mitigation_action}
                        </span>
                        {alert.id && !alert.acknowledged && (
                          <button
                            onClick={() => void handleAck(alert.id)}
                            title="Acknowledge alert"
                            className="rounded p-1 nat-text-muted hover:text-emerald-700 cursor-pointer"
                          >
                            <CheckCircle2 className="h-4 w-4" />
                          </button>
                        )}
                        <button
                          onClick={() => setExpandedId(isOpen ? null : key)}
                          className="rounded p-1 nat-text-muted hover:opacity-75 cursor-pointer"
                        >
                          {isOpen ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
                        </button>
                      </div>
                    </div>

                    {alert.suricata_msg && (
                      <div className="mt-1.5 text-xs nat-text-secondary">
                        Suricata SID <span className="font-mono text-amber-700 dark:text-amber-300">{alert.suricata_sid}</span>: {alert.suricata_msg}
                      </div>
                    )}

                    {isOpen && (
                      <div className="mt-3 border-t pt-3 space-y-3 text-xs" style={{ borderColor: 'var(--border-soft)' }}>
                        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                          <div>
                            <div className="font-semibold nat-text-secondary mb-1.5">Top Contributing Features</div>
                            <div className="space-y-1">
                              {(alert.top_features || []).map((f) => (
                                <div key={f.feature} className="flex justify-between nat-text-muted">
                                  <span>{f.feature}</span>
                                  <span className="font-mono text-emerald-800 dark:text-emerald-300 tabular-nums">
                                    {f.value} (z={f.z_deviation})
                                  </span>
                                </div>
                              ))}
                            </div>
                          </div>
                          <div>
                            <div className="font-semibold nat-text-secondary mb-1.5">
                              Anomaly Score: <span className="text-amber-700 dark:text-amber-300 tabular-nums">{alert.anomaly_score}</span>
                              {alert.intel && (
                                <span className="ml-2 text-[11px] font-normal nat-text-muted">
                                  · {alert.intel.org} ({alert.intel.asn})
                                </span>
                              )}
                            </div>
                            {alert.base_votes && (
                              <div className="flex flex-wrap gap-1.5">
                                {Object.entries(alert.base_votes).map(([m, v]) => (
                                  <span key={m} className="nat-subtle rounded px-2 py-0.5 text-[11px] nat-text-secondary">
                                    {m}: <strong className="nat-text">{v}</strong>
                                  </span>
                                ))}
                              </div>
                            )}
                          </div>
                        </div>

                        {alert.id && (
                          <div className="flex flex-wrap items-center justify-between gap-2 border-t pt-2.5" style={{ borderColor: 'var(--border-soft)' }}>
                            <span className="text-[11px] nat-text-muted">
                              Analyst Feedback {alert.feedback_verdict ? `(Current: ${alert.feedback_verdict})` : '(Feeds fine-tuning queue)'}
                            </span>
                            <div className="flex gap-2">
                              <button
                                onClick={() => void handleFeedback(alert, 'CONFIRMED')}
                                className="inline-flex items-center gap-1 rounded-md border border-emerald-700/30 bg-emerald-500/10 px-2.5 py-1 text-[11px] font-medium text-emerald-800 dark:text-emerald-300 cursor-pointer"
                              >
                                <ThumbsUp className="h-3 w-3" /> Confirm Attack
                              </button>
                              <button
                                onClick={() => void handleFeedback(alert, 'FALSE_POSITIVE')}
                                className="inline-flex items-center gap-1 rounded-md border border-amber-700/30 bg-amber-500/10 px-2.5 py-1 text-[11px] font-medium text-amber-800 dark:text-amber-300 cursor-pointer"
                              >
                                <ThumbsDown className="h-3 w-3" /> Flag False Positive
                              </button>
                            </div>
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>

        <div className="nat-card rounded-xl p-5">
          <div className="flex items-center justify-between mb-3">
            <h3 className="text-sm font-semibold nat-text">IPS Quarantined IPs</h3>
            <a
              href="/api/export/blocklist.csv"
              className="nat-subtle inline-flex items-center gap-1 rounded-lg px-2.5 py-1 text-[11px] font-medium nat-text-secondary hover:opacity-80"
            >
              <Download className="h-3 w-3" /> CSV
            </a>
          </div>
          <div className="space-y-2.5 max-h-[460px] overflow-y-auto pr-1">
            {overview.blocked_ips.length === 0 ? (
              <p className="text-xs nat-text-muted">No quarantined IPs yet.</p>
            ) : (
              overview.blocked_ips.map((b) => (
                <div key={b.id} className="nat-elevated flex items-start justify-between gap-2 rounded-lg p-3">
                  <div>
                    <div className="font-mono text-xs font-semibold text-rose-700 dark:text-rose-300">{b.ip_address}</div>
                    <div className="mt-0.5 text-[11px] nat-text-secondary">{b.reason}</div>
                    <div className="mt-1 text-[10px] nat-text-muted">
                      Class: {b.attack_class} {b.intel ? `· ${b.intel.country} (${b.intel.asn})` : ''}
                    </div>
                  </div>
                  <button
                    onClick={() => void handleUnblock(b.ip_address)}
                    title="Unblock IP"
                    className="rounded p-1.5 nat-text-muted hover:text-rose-600 cursor-pointer"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
