import { lazy, Suspense, useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Award,
  Check,
  KeyRound,
  LogOut,
  Microscope,
  Palette,
  Radio,
  Shield,
  ShieldCheck,
  UserCheck,
  Workflow,
  X,
} from 'lucide-react';
import { api, getApiBaseUrl, isCloudDemoHost, setAuthRequiredHandler, setStoredToken } from './api';
import {
  THEMES,
  type AlertItem,
  type AuthUser,
  type BenchmarkReport,
  type DashboardOverview,
  type EveEvent,
  type ThemeId,
} from './types';

const LiveMonitor = lazy(() => import('./components/LiveMonitor').then((m) => ({ default: m.LiveMonitor })));
const ModelArena = lazy(() => import('./components/ModelArena').then((m) => ({ default: m.ModelArena })));
const FlowAnalyzer = lazy(() => import('./components/FlowAnalyzer').then((m) => ({ default: m.FlowAnalyzer })));
const SuricataConsole = lazy(() => import('./components/SuricataConsole').then((m) => ({ default: m.SuricataConsole })));
const GovernanceConsole = lazy(() =>
  import('./components/GovernanceConsole').then((m) => ({ default: m.GovernanceConsole }))
);

type TabKey = 'monitor' | 'models' | 'analyzer' | 'suricata' | 'governance';

export default function App() {
  const [tab, setTab] = useState<TabKey>('monitor');
  const [overview, setOverview] = useState<DashboardOverview | null>(null);
  const [benchmark, setBenchmark] = useState<BenchmarkReport | null>(null);
  const [liveEvents, setLiveEvents] = useState<AlertItem[]>([]);
  const [liveEveStream, setLiveEveStream] = useState<EveEvent[]>([]);
  const [wsConnected, setWsConnected] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const cloudDemo = isCloudDemoHost();

  const [themeId, setThemeId] = useState<ThemeId>(() => {
    try {
      const saved = localStorage.getItem('sentinel_theme_id') as ThemeId | null;
      return saved && THEMES.some((t) => t.id === saved) ? saved : 'sage';
    } catch {
      return 'sage';
    }
  });
  const [showThemes, setShowThemes] = useState(false);

  const [authUser, setAuthUser] = useState<AuthUser | null>(null);
  const [showLogin, setShowLogin] = useState(false);
  const [loginUsername, setLoginUsername] = useState('admin');
  const [loginPassword, setLoginPassword] = useState('SentinelAdmin!2026');
  const [loginError, setLoginError] = useState<string | null>(null);
  const [loggingIn, setLoggingIn] = useState(false);

  const activeTheme = THEMES.find((t) => t.id === themeId) ?? THEMES[0];

  useEffect(() => {
    const root = document.documentElement;
    root.setAttribute('data-theme', activeTheme.id);
    if (activeTheme.isDark) root.classList.add('theme-dark');
    else root.classList.remove('theme-dark');
    try {
      localStorage.setItem('sentinel_theme_id', activeTheme.id);
    } catch {
      // ignore
    }
  }, [activeTheme]);

  useEffect(() => {
    setAuthRequiredHandler(() => setShowLogin(true));
    api
      .getMe()
      .then((res) => setAuthUser(res.user))
      .catch(() => setAuthUser(null));
    return () => setAuthRequiredHandler(null);
  }, []);

  const loadInitial = useCallback(async () => {
    try {
      const [ov, bm] = await Promise.all([api.getOverview(), api.getBenchmarks()]);
      setOverview(ov);
      setBenchmark(bm);
      setError(null);
      return true;
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Backend connection failed');
      return false;
    }
  }, []);

  useEffect(() => {
    let active = true;
    let timer: number | undefined;

    const attempt = async () => {
      const ok = await loadInitial();
      if (!ok && active) {
        timer = window.setTimeout(attempt, 2500);
      }
    };

    void attempt();
    return () => {
      active = false;
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, [loadInitial]);

  useEffect(() => {
    if (cloudDemo) return;
    let ws: WebSocket | null = null;
    let reconnectTimer: number | undefined;
    let disposed = false;

    const connect = () => {
      if (disposed) return;
      const base = getApiBaseUrl();
      let wsUrl: string;
      if (base) {
        wsUrl = `${base.replace(/^http/, 'ws')}/ws/telemetry`;
      } else {
        const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
        wsUrl = `${proto}//${window.location.host}/ws/telemetry`;
      }
      ws = new WebSocket(wsUrl);

      ws.onopen = () => {
        if (!disposed) setWsConnected(true);
      };
      ws.onclose = () => {
        if (disposed) return;
        setWsConnected(false);
        reconnectTimer = window.setTimeout(connect, 2500);
      };
      ws.onerror = () => {
        ws?.close();
      };
      ws.onmessage = (msg) => {
        try {
          const parsed = JSON.parse(msg.data);
          if (parsed.type === 'snapshot') {
            setOverview((prev) =>
              prev
                ? {
                    ...prev,
                    timeline: Array.isArray(parsed.timeline) && parsed.timeline.length > 0 ? parsed.timeline : prev.timeline,
                    kpis: {
                      ...prev.kpis,
                      ips_auto_block:
                        typeof parsed.ips_auto_block === 'boolean' ? parsed.ips_auto_block : prev.kpis.ips_auto_block,
                    },
                  }
                : prev
            );
          } else if (parsed.type === 'flow_event' && parsed.data) {
            const ev = parsed.data as AlertItem;
            setLiveEvents((prev) => [ev, ...prev].slice(0, 40));
            if (ev.attack_class !== 'BENIGN') {
              setOverview((prev) => {
                if (!prev) return prev;
                const breakdown = [...prev.attack_breakdown];
                const idx = breakdown.findIndex((b) => b.name === ev.attack_class);
                if (idx >= 0) {
                  breakdown[idx] = { ...breakdown[idx], value: breakdown[idx].value + 1 };
                } else {
                  breakdown.push({ name: ev.attack_class, value: 1 });
                }
                return {
                  ...prev,
                  attack_breakdown: breakdown,
                  kpis: {
                    ...prev.kpis,
                    total_alerts: prev.kpis.total_alerts + 1,
                    critical_alerts: prev.kpis.critical_alerts + (ev.severity === 'CRITICAL' ? 1 : 0),
                  },
                };
              });
              if (ev.mitigation_action === 'DROPPED (IPS)') {
                void loadInitial();
              }
            }
          } else if (parsed.type === 'eve_event' && parsed.data) {
            setLiveEveStream((prev) => [parsed.data as EveEvent, ...prev].slice(0, 40));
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
    };

    connect();
    return () => {
      disposed = true;
      if (reconnectTimer !== undefined) window.clearTimeout(reconnectTimer);
      ws?.close();
    };
  }, [cloudDemo, loadInitial]);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoggingIn(true);
    setLoginError(null);
    try {
      const res = await api.login(loginUsername, loginPassword);
      setStoredToken(res.access_token);
      setAuthUser(res.user);
      setShowLogin(false);
    } catch (err) {
      setLoginError(err instanceof Error ? err.message : 'Sign in failed');
    } finally {
      setLoggingIn(false);
    }
  };

  const handleLogout = () => {
    setStoredToken(null);
    setAuthUser(null);
  };

  const navItems: { key: TabKey; label: string; icon: typeof Activity }[] = [
    { key: 'monitor', label: 'Threat Monitor', icon: Activity },
    { key: 'models', label: 'Model Arena', icon: Award },
    { key: 'analyzer', label: 'PCAP & CSV Lab', icon: Microscope },
    { key: 'suricata', label: 'Suricata & EVE', icon: Shield },
    { key: 'governance', label: 'SOAR & Governance', icon: Workflow },
  ];

  return (
    <div className="min-h-screen flex flex-col">
      {/* Executive Header */}
      <header
        className="sticky top-0 z-30 border-b backdrop-blur-md"
        style={{
          backgroundColor: 'var(--header-bg)',
          borderColor: 'var(--border-soft)',
        }}
      >
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6">
          <div className="flex items-center gap-3">
            <div
              className="flex h-9 w-9 items-center justify-center rounded-lg text-white shadow-sm"
              style={{ backgroundColor: 'var(--accent-primary)' }}
            >
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-base font-bold tracking-tight nat-text">SentinelIDS</h1>
                <span
                  className="rounded-full px-2 py-0.5 text-[10px] font-semibold"
                  style={{ backgroundColor: 'var(--accent-soft)', color: 'var(--accent-text)' }}
                >
                  v2.1 Enterprise
                </span>
              </div>
              <p className="text-[11px] nat-text-muted">
                Hybrid Suricata Signature, Stacking ML & Zero-Day Anomaly Platform
              </p>
            </div>
          </div>

          <nav className="flex flex-wrap items-center gap-1">
            {navItems.map((item) => {
              const Icon = item.icon;
              const active = tab === item.key;
              return (
                <button
                  key={item.key}
                  onClick={() => setTab(item.key)}
                  className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition cursor-pointer"
                  style={
                    active
                      ? {
                          backgroundColor: 'var(--accent-soft)',
                          color: 'var(--accent-text)',
                          border: '1px solid var(--border-strong)',
                          fontWeight: 600,
                        }
                      : {
                          color: 'var(--text-secondary)',
                          border: '1px solid transparent',
                        }
                  }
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
                cloudDemo
                  ? 'border-teal-600/30 bg-teal-500/10 text-teal-800 dark:text-teal-300'
                  : wsConnected
                  ? 'border-emerald-600/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                  : 'border-amber-600/30 bg-amber-500/10 text-amber-700 dark:text-amber-300'
              }`}
            >
              <Radio className="h-3 w-3" />
              {cloudDemo ? 'Cloud Demo' : wsConnected ? 'Live' : 'Syncing'}
            </span>

            {/* Multi-Theme Switcher */}
            <div className="relative">
              <button
                onClick={() => setShowThemes((s) => !s)}
                title="Switch interface theme"
                className="inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 font-medium nat-text-secondary hover:opacity-85 cursor-pointer"
                style={{ borderColor: 'var(--border-soft)', backgroundColor: 'var(--bg-subtle)' }}
              >
                <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: activeTheme.swatch }} />
                <Palette className="h-3.5 w-3.5" />
                <span className="hidden sm:inline">{activeTheme.label}</span>
              </button>

              {showThemes && (
                <div
                  className="nat-card absolute right-0 mt-2 w-48 rounded-xl p-1.5 shadow-lg z-50"
                  onMouseLeave={() => setShowThemes(false)}
                >
                  <div className="px-2 py-1 text-[10px] font-semibold uppercase tracking-wider nat-text-muted">
                    Select Theme
                  </div>
                  {THEMES.map((t) => {
                    const selected = t.id === activeTheme.id;
                    return (
                      <button
                        key={t.id}
                        onClick={() => {
                          setThemeId(t.id);
                          setShowThemes(false);
                        }}
                        className="flex w-full items-center justify-between rounded-lg px-2.5 py-1.5 text-left text-xs transition cursor-pointer hover:opacity-85"
                        style={
                          selected
                            ? { backgroundColor: 'var(--accent-soft)', color: 'var(--accent-text)', fontWeight: 600 }
                            : { color: 'var(--text-secondary)' }
                        }
                      >
                        <span className="flex items-center gap-2">
                          <span className="h-3 w-3 rounded-full border border-black/10" style={{ backgroundColor: t.swatch }} />
                          {t.label}
                        </span>
                        {selected && <Check className="h-3.5 w-3.5" />}
                      </button>
                    );
                  })}
                </div>
              )}
            </div>

            {authUser ? (
              <div
                className="inline-flex items-center gap-2 rounded-lg border px-2.5 py-1"
                style={{ borderColor: 'var(--border-soft)', backgroundColor: 'var(--bg-subtle)' }}
              >
                <UserCheck className="h-3.5 w-3.5 text-emerald-600" />
                <span className="font-medium nat-text">
                  {authUser.username}{' '}
                  <span className="text-[10px] uppercase nat-text-muted">({authUser.role})</span>
                </span>
                <button
                  onClick={handleLogout}
                  title="Sign out"
                  className="nat-text-muted hover:text-rose-600 cursor-pointer"
                >
                  <LogOut className="h-3.5 w-3.5" />
                </button>
              </div>
            ) : (
              <button
                onClick={() => setShowLogin(true)}
                className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 font-semibold text-white cursor-pointer hover:opacity-90"
                style={{ backgroundColor: 'var(--accent-primary)' }}
              >
                <KeyRound className="h-3.5 w-3.5" />
                SOC Sign In
              </button>
            )}
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 sm:px-6">
        {error && (
          <div className="mb-5 flex items-center justify-between rounded-xl border border-amber-600/30 bg-amber-500/10 px-4 py-3 text-xs text-amber-800 dark:text-amber-200">
            <span>Connecting to SentinelIDS backend ({error}) — retrying automatically...</span>
            <button
              onClick={() => void loadInitial()}
              className="rounded-md border border-amber-600/40 px-2.5 py-1 font-semibold hover:bg-amber-500/10 cursor-pointer"
            >
              Retry Now
            </button>
          </div>
        )}

        {!overview || !benchmark ? (
          <div className="nat-card flex h-64 flex-col items-center justify-center gap-2 rounded-xl p-6 text-sm nat-text-secondary">
            <div className="h-5 w-5 animate-spin rounded-full border-2 border-emerald-700 border-t-transparent" />
            <span>Loading SentinelIDS ML Stacking Engine & Suricata Telemetry...</span>
          </div>
        ) : (
          <Suspense
            fallback={
              <div className="nat-card flex h-48 items-center justify-center rounded-xl text-xs nat-text-muted">
                Loading module...
              </div>
            }
          >
            {tab === 'monitor' && (
              <LiveMonitor
                overview={overview}
                liveEvents={liveEvents}
                onRefresh={() => void loadInitial()}
                themeMeta={activeTheme}
              />
            )}
            {tab === 'models' && (
              <ModelArena benchmark={benchmark} onUpdated={setBenchmark} themeMeta={activeTheme} />
            )}
            {tab === 'analyzer' && <FlowAnalyzer />}
            {tab === 'suricata' && <SuricataConsole liveEveStream={liveEveStream} />}
            {tab === 'governance' && <GovernanceConsole authUser={authUser} onRequireLogin={() => setShowLogin(true)} />}
          </Suspense>
        )}
      </main>

      {/* RBAC Sign-In Modal */}
      {showLogin && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/45 p-4 backdrop-blur-xs">
          <div className="nat-card w-full max-w-md rounded-2xl p-6 shadow-xl">
            <div className="flex items-center justify-between mb-4">
              <div className="flex items-center gap-2">
                <KeyRound className="h-5 w-5 text-emerald-700" />
                <h2 className="text-base font-bold nat-text">SOC Operator Authentication</h2>
              </div>
              <button onClick={() => setShowLogin(false)} className="nat-text-muted hover:opacity-75 cursor-pointer">
                <X className="h-4 w-4" />
              </button>
            </div>
            <p className="text-xs nat-text-muted mb-4">
              Protected IPS controls, Suricata rule edits, webhooks, and model retraining require an authenticated operator session.
            </p>

            <div className="mb-4 flex gap-2 text-[11px]">
              <button
                type="button"
                onClick={() => {
                  setLoginUsername('admin');
                  setLoginPassword('SentinelAdmin!2026');
                }}
                className="nat-subtle rounded-lg px-2.5 py-1.5 font-medium nat-text-secondary hover:opacity-80 cursor-pointer"
              >
                Fill Admin Demo
              </button>
              <button
                type="button"
                onClick={() => {
                  setLoginUsername('analyst');
                  setLoginPassword('SentinelAnalyst!2026');
                }}
                className="nat-subtle rounded-lg px-2.5 py-1.5 font-medium nat-text-secondary hover:opacity-80 cursor-pointer"
              >
                Fill Analyst Demo
              </button>
            </div>

            <form onSubmit={handleLogin} className="space-y-3">
              <div>
                <label className="block text-xs font-medium nat-text-secondary mb-1">Username</label>
                <input
                  type="text"
                  value={loginUsername}
                  onChange={(e) => setLoginUsername(e.target.value)}
                  className="nat-subtle w-full rounded-lg px-3 py-2 text-xs nat-text focus:outline-none"
                  required
                />
              </div>
              <div>
                <label className="block text-xs font-medium nat-text-secondary mb-1">Password</label>
                <input
                  type="password"
                  value={loginPassword}
                  onChange={(e) => setLoginPassword(e.target.value)}
                  className="nat-subtle w-full rounded-lg px-3 py-2 text-xs nat-text focus:outline-none"
                  required
                />
              </div>
              {loginError && <div className="text-xs text-rose-600">{loginError}</div>}
              <button
                type="submit"
                disabled={loggingIn}
                className="w-full rounded-lg py-2 text-xs font-semibold text-white cursor-pointer disabled:opacity-50"
                style={{ backgroundColor: 'var(--accent-primary)' }}
              >
                {loggingIn ? 'Signing In...' : 'Sign In to SentinelIDS'}
              </button>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
