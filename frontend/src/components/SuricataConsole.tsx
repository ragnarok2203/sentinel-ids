import { useEffect, useState } from 'react';
import { FileCode2, Plus, Radio, RefreshCw, Shield } from 'lucide-react';
import { api } from '../api';
import type { EveEvent, SuricataRule } from '../types';

interface Props {
  liveEveStream?: EveEvent[];
}

export function SuricataConsole({ liveEveStream = [] }: Props) {
  const [rules, setRules] = useState<SuricataRule[]>([]);
  const [eveEvents, setEveEvents] = useState<EveEvent[]>([]);
  const [newRule, setNewRule] = useState(
    'drop tcp any any -> $HOME_NET 443 (msg:"SENTINEL IPS: HTTPS Flood Burst"; flags:S,12; threshold:type both, track by_src, count 120, seconds 5; classtype:attempted-dos; sid:1000099; rev:1;)'
  );
  const [eveInput, setEveInput] = useState('');
  const [ruleError, setRuleError] = useState<string | null>(null);
  const [eveError, setEveError] = useState<string | null>(null);

  const loadData = async () => {
    try {
      const [rRes, eRes] = await Promise.all([api.getSuricataRules(), api.getEveEvents()]);
      setRules(rRes.rules);
      setEveEvents(eRes.events);
    } catch (err) {
      setRuleError(err instanceof Error ? err.message : 'Failed to load Suricata state');
    }
  };

  useEffect(() => {
    void loadData();
  }, []);

  const handleToggleRule = async (sid: number) => {
    setRuleError(null);
    try {
      await api.toggleSuricataRule(sid);
      void loadData();
    } catch (err) {
      setRuleError(err instanceof Error ? err.message : 'Failed to toggle rule');
    }
  };

  const handleAddRule = async () => {
    setRuleError(null);
    try {
      await api.createSuricataRule(newRule);
      void loadData();
    } catch (err) {
      setRuleError(err instanceof Error ? err.message : 'Invalid rule');
    }
  };

  const handleIngestEve = async () => {
    if (!eveInput.trim()) return;
    setEveError(null);
    try {
      const res = await api.ingestEve(eveInput);
      setEveEvents((prev) => [...res.events, ...prev].slice(0, 60));
      setEveInput('');
    } catch (err) {
      setEveError(err instanceof Error ? err.message : 'Failed to parse NDJSON lines');
    }
  };

  const mergedEve = [...liveEveStream, ...eveEvents].slice(0, 60);

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        {/* Suricata Rules Manager */}
        <div className="nat-card rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-semibold nat-text flex items-center gap-2">
                <Shield className="h-4 w-4 text-emerald-700" />
                Suricata 7.x Signatures (`custom.rules`)
              </h3>
              <p className="text-xs nat-text-muted">Live IDS/IPS rule registry synced with detection engine</p>
            </div>
            <button
              onClick={() => void loadData()}
              className="nat-subtle rounded-lg p-1.5 nat-text-secondary hover:opacity-80 cursor-pointer"
            >
              <RefreshCw className="h-4 w-4" />
            </button>
          </div>

          <div className="space-y-2 max-h-96 overflow-y-auto pr-1">
            {rules.map((r) => (
              <div key={r.sid} className="nat-elevated rounded-lg p-3 space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`rounded px-2 py-0.5 text-[10px] font-bold uppercase ${
                        r.action === 'drop'
                          ? 'bg-rose-500/15 text-rose-700 dark:text-rose-300'
                          : 'bg-teal-500/15 text-teal-800 dark:text-teal-300'
                      }`}
                    >
                      {r.action}
                    </span>
                    <span className="font-mono text-xs text-amber-700 dark:text-amber-300">SID:{r.sid}</span>
                    <span className="text-xs font-semibold nat-text">{r.msg}</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="text-[11px] font-mono nat-text-muted tabular-nums">{r.hits} hits</span>
                    <button
                      onClick={() => void handleToggleRule(r.sid)}
                      className={`rounded px-2.5 py-0.5 text-[11px] font-semibold cursor-pointer ${
                        r.enabled
                          ? 'bg-emerald-500/15 text-emerald-800 dark:text-emerald-300'
                          : 'nat-subtle nat-text-muted'
                      }`}
                    >
                      {r.enabled ? 'Enabled' : 'Disabled'}
                    </button>
                  </div>
                </div>
                <pre className="overflow-x-auto font-mono text-[10px] nat-text-muted">{r.raw_rule}</pre>
              </div>
            ))}
          </div>

          <div className="border-t pt-3 space-y-2" style={{ borderColor: 'var(--border-soft)' }}>
            <label className="block text-xs font-semibold nat-text-secondary">Add Custom Suricata Rule</label>
            <textarea
              rows={2}
              value={newRule}
              onChange={(e) => setNewRule(e.target.value)}
              className="nat-subtle w-full rounded-lg p-2.5 font-mono text-xs nat-text focus:outline-none"
            />
            {ruleError && <div className="text-xs text-rose-600">{ruleError}</div>}
            <button
              onClick={() => void handleAddRule()}
              className="inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-bold text-white cursor-pointer"
              style={{ backgroundColor: 'var(--accent-primary)' }}
            >
              <Plus className="h-3.5 w-3.5" /> Deploy Rule
            </button>
          </div>
        </div>

        {/* eve.json Inspector & NDJSON Ingest */}
        <div className="nat-card rounded-xl p-5 space-y-4">
          <div>
            <h3 className="text-sm font-semibold nat-text flex items-center gap-2">
              <FileCode2 className="h-4 w-4 text-amber-700" />
              Suricata `eve.json` Telemetry Stream
            </h3>
            <p className="text-xs nat-text-muted">
              Live NDJSON alerts tailed continuously from `eve.json` or pasted from `/var/log/suricata/eve.json`
            </p>
          </div>

          <div className="space-y-2 max-h-80 overflow-y-auto pr-1">
            {mergedEve.length === 0 ? (
              <div className="nat-elevated rounded-lg p-4 text-xs nat-text-muted">
                No `eve.json` alerts yet — trigger an attack in Threat Monitor or paste NDJSON below.
              </div>
            ) : (
              mergedEve.map((ev, idx) => (
                <div key={`${ev.timestamp}-${idx}`} className="nat-elevated rounded-lg p-2.5 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-amber-800 dark:text-amber-300">
                      {ev.signature || ev.event_type.toUpperCase()}
                    </span>
                    <span className="font-mono text-[10px] nat-text-muted">{ev.action}</span>
                  </div>
                  <div className="mt-1 font-mono text-[11px] nat-text-secondary tabular-nums">
                    {ev.src_ip}:{ev.src_port} → {ev.dst_ip}:{ev.dst_port} ({ev.protocol}) · SID{' '}
                    {ev.signature_id ?? 'N/A'}
                  </div>
                </div>
              ))
            )}
          </div>

          <div className="border-t pt-3 space-y-2" style={{ borderColor: 'var(--border-soft)' }}>
            <label className="text-xs font-semibold nat-text-secondary flex items-center gap-1.5">
              <Radio className="h-3.5 w-3.5 text-emerald-700" />
              Ingest External `eve.json` NDJSON Lines
            </label>
            <textarea
              rows={3}
              placeholder='{"timestamp":"2026-11-27T22:00:00Z","event_type":"alert","src_ip":"192.168.1.5","dest_ip":"172.16.24.161","proto":"TCP","alert":{"signature":"Test Alert","signature_id":1000001,"severity":1}}'
              value={eveInput}
              onChange={(e) => setEveInput(e.target.value)}
              className="nat-subtle w-full rounded-lg p-2.5 font-mono text-xs nat-text focus:outline-none"
            />
            {eveError && <div className="text-xs text-rose-600">{eveError}</div>}
            <button
              onClick={() => void handleIngestEve()}
              className="rounded-lg border border-emerald-700/30 bg-emerald-500/12 px-3.5 py-1.5 text-xs font-semibold text-emerald-800 dark:text-emerald-300 hover:bg-emerald-500/20 cursor-pointer"
            >
              Parse & Inspect NDJSON
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
