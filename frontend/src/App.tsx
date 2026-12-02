import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Award,
  Microscope,
  Radio,
  Shield,
  ShieldCheck,
} from 'lucide-react';
import { api } from './api';
import { FlowAnalyzer } from './components/FlowAnalyzer';
import { LiveMonitor } from './components/LiveMonitor';
import { ModelArena } from './components/ModelArena';
import { SuricataConsole } from './components/SuricataConsole';
import type { AlertItem, BenchmarkReport, DashboardOverview } from './types';

type TabKey = 'monitor' | 'models' | 'analyzer' | 'suricata';

export default function App() {
  const [tab, setTab] = useState<TabKey>('monitor');
  const [overview, setOverview] = useState<DashboardOverview | null>(null);
  const [benchmark, setBenchmark] = useState<BenchmarkReport | null>(null);
  const [liveEvents, setLiveEvents] = useState<AlertItem[]>([]);
  const [wsConnected, setWsConnected] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadInitial = useCallback(async () => {
    try {
      const [ov, bm] = await Promise.all([api.getOverview(), api.getBenchmarks()]);
      setOverview(ov);
      setBenchmark(bm);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Backend connection failed');
    }
  }, []);

  useEffect(() => {
    loadInitial();
  }, [loadInitial]);

  useEffect(() => {
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const ws = new WebSocket(`${proto}//${window.location.host}/ws/telemetry`);

    ws.onopen = () => setWsConnected(true);
    ws.onclose = () => setWsConnected(false);
    ws.onerror = () => setWsConnected(false);
    ws.onmessage = (msg) => {
      try {
        const parsed = JSON.parse(msg.data);
        if (parsed.type === 'flow_event' && parsed.data) {
          setLiveEvents((prev) => [parsed.data as AlertItem, ...prev].slice(0, 40));
        } else if (parsed.type === 'timeline_tick' && parsed.data) {
          setOverview((prev) => {
            if (!prev) return prev;
            const nextTimeline = [...prev.timeline, parsed.data].slice(-40);
            return {
              ...prev,
              timeline: nextTimeline,
              kpis: {
                ...prev.kpis,
                packets_inspected: parsed.data.packets_inspected ?? prev.kpis.packets_inspected,
                packets_dropped: parsed.data.packets_dropped ?? prev.kpis.packets_dropped,
              },
            };
          });
        }
      } catch {
        // ignore malformed telemetry
      }
    };

    return () => ws.close();
  }, []);

  const navItems: { key: TabKey; label: string; icon: typeof Activity }[] = [
    { key: 'monitor', label: 'Live Threat Monitor', icon: Activity },
    { key: 'models', label: 'ML Model Arena', icon: Award },
    { key: 'analyzer', label: 'Flow & CSV Analyzer', icon: Microscope },
    { key: 'suricata', label: 'Suricata Rules & EVE', icon: Shield },
  ];

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      {/* Top SOC Header */}
      <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-slate-950/90 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-4 py-3 sm:px-6">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-gradient-to-br from-cyan-500 to-emerald-500 text-slate-950 shadow-lg shadow-cyan-500/20">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <h1 className="text-base font-bold tracking-tight text-white">
                SentinelIDS <span className="text-xs font-medium text-cyan-400">v2.0</span>
              </h1>
              <p className="text-[11px] text-slate-400">
                Hybrid Suricata Signature + Stacking ML & Zero-Day Anomaly Platform
              </p>
            </div>
          </div>

          <nav className="flex flex-wrap items-center gap-1.5">
            {navItems.map((item) => {
              const Icon = item.icon;
              const active = tab === item.key;
              return (
                <button
                  key={item.key}
                  onClick={() => setTab(item.key)}
                  className={`inline-flex items-center gap-2 rounded-lg px-3 py-1.5 text-xs font-semibold transition cursor-pointer ${
                    active
                      ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/40'
                      : 'text-slate-400 hover:bg-slate-900 hover:text-slate-200'
                  }`}
                >
                  <Icon className="h-3.5 w-3.5" />
                  {item.label}
                </button>
              );
            })}
          </nav>

          <div className="flex items-center gap-2 text-xs">
            <span
              className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 font-medium ${
                wsConnected
                  ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                  : 'border-amber-500/30 bg-amber-500/10 text-amber-300'
              }`}
            >
              <Radio className="h-3 w-3" />
              {wsConnected ? 'WS Live' : 'Connecting'}
            </span>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 sm:px-6">
        {error && (
          <div className="mb-6 rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
            Unable to reach SentinelIDS backend: {error}. Ensure FastAPI is running on port 8000.
          </div>
        )}

        {!overview || !benchmark ? (
          <div className="flex h-64 items-center justify-center text-sm text-slate-400">
            Initializing SentinelIDS ML Stacking Engine & Suricata Rules...
          </div>
        ) : (
          <>
            {tab === 'monitor' && (
              <LiveMonitor overview={overview} liveEvents={liveEvents} onRefresh={loadInitial} />
            )}
            {tab === 'models' && (
              <ModelArena benchmark={benchmark} onUpdated={setBenchmark} />
            )}
            {tab === 'analyzer' && <FlowAnalyzer />}
            {tab === 'suricata' && <SuricataConsole />}
          </>
        )}
      </main>
    </div>
  );
}
