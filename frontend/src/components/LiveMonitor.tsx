import { useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Ban,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Cpu,
  Flame,
  ShieldAlert,
  ShieldCheck,
  Terminal,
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
}

const SEV_STYLE: Record<string, string> = {
  CRITICAL: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
  HIGH: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  MEDIUM: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40',
  LOW: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
};

const BAR_COLORS = ['#f43f5e', '#f59e0b', '#06b6d4', '#a855f7', '#ec4899', '#10b981'];

export function LiveMonitor({ overview, liveEvents, onRefresh }: Props) {
  const [simulating, setSimulating] = useState<string | null>(null);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [togglingIPS, setTogglingIPS] = useState(false);

  const mergedAlerts = [...liveEvents, ...overview.recent_alerts]
    .filter((a) => a.attack_class !== 'BENIGN')
    .slice(0, 30);

  const handleSimulate = async (scenario: string) => {
    setSimulating(scenario);
    try {
      await api.simulateAttack(scenario, 4);
      onRefresh();
    } finally {
      setSimulating(null);
    }
  };

  const handleToggleIPS = async () => {
    setTogglingIPS(true);
    try {
      await api.toggleIPS(!overview.kpis.ips_auto_block);
      onRefresh();
    } finally {
      setTogglingIPS(false);
    }
  };

  const handleAck = async (id?: number) => {
    if (!id) return;
    await api.acknowledgeAlert(id);
    onRefresh();
  };

  const handleUnblock = async (ip: string) => {
    await api.unblockIP(ip);
    onRefresh();
  };

  const { kpis } = overview;

  return (
    <div className="space-y-6">
      {/* KPI Grid */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-5">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="flex items-center justify-between text-xs font-medium text-slate-400">
            <span>Stacking Accuracy</span>
            <Cpu className="h-4 w-4 text-cyan-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-white">
            {(kpis.stacking_accuracy * 100).toFixed(2)}%
          </div>
          <div className="mt-1 text-xs text-emerald-400">
            TPR {(kpis.stacking_tpr * 100).toFixed(1)}% · FPR {(kpis.stacking_fpr * 100).toFixed(2)}%
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="flex items-center justify-between text-xs font-medium text-slate-400">
            <span>Threats Detected</span>
            <ShieldAlert className="h-4 w-4 text-amber-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-white">{kpis.total_alerts}</div>
          <div className="mt-1 text-xs text-rose-400">{kpis.critical_alerts} critical severity</div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="flex items-center justify-between text-xs font-medium text-slate-400">
            <span>Packets Inspected</span>
            <Activity className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-white">
            {kpis.packets_inspected.toLocaleString()}
          </div>
          <div className="mt-1 text-xs text-slate-400">
            {kpis.packets_dropped.toLocaleString()} malicious pkts dropped
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="flex items-center justify-between text-xs font-medium text-slate-400">
            <span>IPS Blocklist</span>
            <Ban className="h-4 w-4 text-rose-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-white">{kpis.blocked_ips}</div>
          <div className="mt-1 text-xs text-slate-400">Active quarantined hosts</div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 flex flex-col justify-between">
          <div className="flex items-center justify-between text-xs font-medium text-slate-400">
            <span>Active IPS Mitigation</span>
            {kpis.ips_auto_block ? (
              <ShieldCheck className="h-4 w-4 text-emerald-400" />
            ) : (
              <AlertTriangle className="h-4 w-4 text-amber-400" />
            )}
          </div>
          <button
            onClick={handleToggleIPS}
            disabled={togglingIPS}
            className={`mt-2 w-full rounded-lg px-3 py-2 text-xs font-semibold transition cursor-pointer ${
              kpis.ips_auto_block
                ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 hover:bg-emerald-500/30'
                : 'bg-amber-500/20 text-amber-300 border border-amber-500/40 hover:bg-amber-500/30'
            }`}
          >
            {kpis.ips_auto_block ? 'IPS AUTO-DROP: ON' : 'IDS MONITOR ONLY'}
          </button>
        </div>
      </div>

      {/* Charts + Simulator */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <div className="lg:col-span-2 rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-semibold text-white">Real-Time Traffic & Intrusion Telemetry</h3>
              <p className="text-xs text-slate-400">Benign vs malicious flows processed by Hybrid Suricata + ML Engine</p>
            </div>
            <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-500/10 px-2.5 py-1 text-xs font-medium text-emerald-400">
              <span className="h-2 w-2 rounded-full bg-emerald-400 animate-pulse" /> Live Stream
            </span>
          </div>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={overview.timeline}>
                <defs>
                  <linearGradient id="gradBenign" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#06b6d4" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="gradAttack" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#f43f5e" stopOpacity={0.45} />
                    <stop offset="95%" stopColor="#f43f5e" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="time" stroke="#64748b" fontSize={11} />
                <YAxis stroke="#64748b" fontSize={11} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', borderRadius: 8 }}
                />
                <Area type="monotone" dataKey="benign_flows" name="Benign Flows" stroke="#06b6d4" fill="url(#gradBenign)" />
                <Area type="monotone" dataKey="attack_flows" name="Attack Flows" stroke="#f43f5e" fill="url(#gradAttack)" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h3 className="text-sm font-semibold text-white">Threat Vector Distribution</h3>
          <p className="text-xs text-slate-400 mb-4">Detected classes persisted in SQLite telemetry store</p>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={overview.attack_breakdown} layout="vertical" margin={{ left: 10, right: 16 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" horizontal={false} />
                <XAxis type="number" stroke="#64748b" fontSize={11} />
                <YAxis type="category" dataKey="name" stroke="#94a3b8" fontSize={11} width={92} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', borderRadius: 8 }}
                />
                <Bar dataKey="value" name="Alerts" radius={[0, 4, 4, 0]}>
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
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
          <div className="flex items-center gap-2">
            <Flame className="h-4 w-4 text-rose-400" />
            <h3 className="text-sm font-semibold text-white">Live Cyber Attack Simulator</h3>
          </div>
          <span className="text-xs text-slate-400">
            Replays hping3 / nmap / hydra / C2 / Zero-Day flows directly through Suricata + Stacking ML
          </span>
        </div>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {overview.scenarios.map((sc) => (
            <button
              key={sc.key}
              onClick={() => handleSimulate(sc.key)}
              disabled={simulating !== null}
              className="group flex flex-col justify-between rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-left transition hover:border-rose-500/50 hover:bg-slate-900 cursor-pointer disabled:opacity-50"
            >
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-slate-200 group-hover:text-rose-300">
                  {sc.label}
                </span>
                <Zap className={`h-3.5 w-3.5 ${simulating === sc.key ? 'text-amber-400 animate-spin' : 'text-rose-400'}`} />
              </div>
              <div className="mt-2 flex items-center gap-1.5 font-mono text-[10px] text-slate-500 truncate">
                <Terminal className="h-3 w-3 shrink-0" />
                <span className="truncate">{sc.command}</span>
              </div>
            </button>
          ))}
        </div>
      </div>

      {/* Bottom Split: Alert Feed + Blocklist */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <div className="xl:col-span-2 rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h3 className="text-sm font-semibold text-white mb-3">Hybrid Detection Feed (Suricata + ML Stacking)</h3>
          <div className="space-y-2.5 max-h-[460px] overflow-y-auto pr-1">
            {mergedAlerts.map((alert, i) => {
              const key = `${alert.id ?? 'ws'}-${alert.timestamp}-${i}`;
              const isOpen = expandedId === key;
              return (
                <div
                  key={key}
                  className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 transition hover:border-slate-700"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2.5">
                      <span
                        className={`rounded border px-2 py-0.5 text-[10px] font-bold uppercase ${
                          SEV_STYLE[alert.severity] || SEV_STYLE.LOW
                        }`}
                      >
                        {alert.severity}
                      </span>
                      <span className="text-sm font-semibold text-white">{alert.attack_class}</span>
                      <span className="font-mono text-xs text-cyan-300">
                        {alert.src_ip}:{alert.src_port} → {alert.dst_ip}:{alert.dst_port}
                      </span>
                    </div>
                    <div className="flex items-center gap-2">
                      <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] font-medium text-slate-300">
                        Conf {(alert.confidence * 100).toFixed(1)}%
                      </span>
                      <span
                        className={`rounded px-2 py-0.5 text-[11px] font-semibold ${
                          alert.mitigation_action.includes('DROPPED')
                            ? 'bg-rose-500/20 text-rose-300'
                            : 'bg-amber-500/20 text-amber-300'
                        }`}
                      >
                        {alert.mitigation_action}
                      </span>
                      {alert.id && !alert.acknowledged && (
                        <button
                          onClick={() => handleAck(alert.id)}
                          title="Acknowledge alert"
                          className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-emerald-400 cursor-pointer"
                        >
                          <CheckCircle2 className="h-4 w-4" />
                        </button>
                      )}
                      <button
                        onClick={() => setExpandedId(isOpen ? null : key)}
                        className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-white cursor-pointer"
                      >
                        {isOpen ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
                      </button>
                    </div>
                  </div>
                  {alert.suricata_msg && (
                    <div className="mt-1.5 text-xs text-slate-400">
                      Suricata SID <span className="font-mono text-amber-300">{alert.suricata_sid}</span>: {alert.suricata_msg}
                    </div>
                  )}
                  {isOpen && (
                    <div className="mt-3 border-t border-slate-800 pt-3 grid grid-cols-1 gap-3 md:grid-cols-2 text-xs">
                      <div>
                        <div className="font-semibold text-slate-300 mb-1.5">Top Contributing Features</div>
                        <div className="space-y-1">
                          {(alert.top_features || []).map((f) => (
                            <div key={f.feature} className="flex justify-between text-slate-400">
                              <span>{f.feature}</span>
                              <span className="font-mono text-cyan-300">
                                {f.value} (z={f.z_deviation})
                              </span>
                            </div>
                          ))}
                        </div>
                      </div>
                      <div>
                        <div className="font-semibold text-slate-300 mb-1.5">
                          Anomaly Score: <span className="text-amber-300">{alert.anomaly_score}</span>
                        </div>
                        {alert.base_votes && (
                          <div className="flex flex-wrap gap-1.5">
                            {Object.entries(alert.base_votes).map(([m, v]) => (
                              <span key={m} className="rounded bg-slate-900 border border-slate-800 px-2 py-0.5 text-[11px] text-slate-300">
                                {m}: <strong className="text-white">{v}</strong>
                              </span>
                            ))}
                          </div>
                        )}
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h3 className="text-sm font-semibold text-white mb-3">IPS Quarantined IPs</h3>
          <div className="space-y-2.5 max-h-[460px] overflow-y-auto pr-1">
            {overview.blocked_ips.length === 0 ? (
              <p className="text-xs text-slate-500">No quarantined IPs yet.</p>
            ) : (
              overview.blocked_ips.map((b) => (
                <div
                  key={b.id}
                  className="flex items-start justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/70 p-3"
                >
                  <div>
                    <div className="font-mono text-xs font-semibold text-rose-300">{b.ip_address}</div>
                    <div className="mt-0.5 text-[11px] text-slate-400">{b.reason}</div>
                    <div className="mt-1 text-[10px] text-slate-500">Class: {b.attack_class}</div>
                  </div>
                  <button
                    onClick={() => handleUnblock(b.ip_address)}
                    title="Unblock IP"
                    className="rounded p-1.5 text-slate-400 hover:bg-slate-800 hover:text-rose-300 cursor-pointer"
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
