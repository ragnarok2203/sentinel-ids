import { useEffect, useState } from 'react';
import { FileCode2, Plus, Radio, RefreshCw, Shield } from 'lucide-react';
import { api } from '../api';
import type { EveEvent, SuricataRule } from '../types';

export function SuricataConsole() {
  const [rules, setRules] = useState<SuricataRule[]>([]);
  const [eveEvents, setEveEvents] = useState<EveEvent[]>([]);
  const [newRule, setNewRule] = useState(
    'drop tcp any any -> $HOME_NET 443 (msg:"SENTINEL IPS: HTTPS Flood Burst"; flags:S,12; threshold:type both, track by_src, count 120, seconds 5; classtype:attempted-dos; sid:1000099; rev:1;)'
  );
  const [eveInput, setEveInput] = useState('');
  const [ruleError, setRuleError] = useState<string | null>(null);

  const loadData = async () => {
    const [rRes, eRes] = await Promise.all([api.getSuricataRules(), api.getEveEvents()]);
    setRules(rRes.rules);
    setEveEvents(eRes.events);
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleToggleRule = async (sid: number) => {
    await api.toggleSuricataRule(sid);
    loadData();
  };

  const handleAddRule = async () => {
    setRuleError(null);
    try {
      await api.createSuricataRule(newRule);
      loadData();
    } catch (err) {
      setRuleError(err instanceof Error ? err.message : 'Invalid rule');
    }
  };

  const handleIngestEve = async () => {
    if (!eveInput.trim()) return;
    const res = await api.ingestEve(eveInput);
    setEveEvents((prev) => [...res.events, ...prev].slice(0, 60));
    setEveInput('');
  };

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        {/* Suricata Rules Manager */}
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                <Shield className="h-4 w-4 text-cyan-400" />
                Suricata 7.x Signatures (`custom.rules`)
              </h3>
              <p className="text-xs text-slate-400">Live IDS/IPS rule registry synced with detection engine</p>
            </div>
            <button
              onClick={loadData}
              className="rounded-lg border border-slate-700 p-1.5 text-slate-300 hover:text-white cursor-pointer"
            >
              <RefreshCw className="h-4 w-4" />
            </button>
          </div>

          <div className="space-y-2 max-h-96 overflow-y-auto pr-1">
            {rules.map((r) => (
              <div
                key={r.sid}
                className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 space-y-1.5"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span
                      className={`rounded px-2 py-0.5 text-[10px] font-bold uppercase ${
                        r.action === 'drop'
                          ? 'bg-rose-500/20 text-rose-300'
                          : 'bg-cyan-500/20 text-cyan-300'
                      }`}
                    >
                      {r.action}
                    </span>
                    <span className="font-mono text-xs text-amber-300">SID:{r.sid}</span>
                    <span className="text-xs font-semibold text-white">{r.msg}</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="text-[11px] font-mono text-slate-400">{r.hits} hits</span>
                    <button
                      onClick={() => handleToggleRule(r.sid)}
                      className={`rounded px-2.5 py-0.5 text-[11px] font-semibold cursor-pointer ${
                        r.enabled
                          ? 'bg-emerald-500/20 text-emerald-300'
                          : 'bg-slate-800 text-slate-400'
                      }`}
                    >
                      {r.enabled ? 'Enabled' : 'Disabled'}
                    </button>
                  </div>
                </div>
                <pre className="overflow-x-auto font-mono text-[10px] text-slate-500">{r.raw_rule}</pre>
              </div>
            ))}
          </div>

          <div className="border-t border-slate-800 pt-3 space-y-2">
            <label className="block text-xs font-semibold text-slate-300">Add Custom Suricata Rule</label>
            <textarea
              rows={2}
              value={newRule}
              onChange={(e) => setNewRule(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 p-2.5 font-mono text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
            />
            {ruleError && <div className="text-xs text-rose-400">{ruleError}</div>}
            <button
              onClick={handleAddRule}
              className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3.5 py-1.5 text-xs font-bold text-slate-950 hover:bg-cyan-400 cursor-pointer"
            >
              <Plus className="h-3.5 w-3.5" /> Deploy Rule
            </button>
          </div>
        </div>

        {/* eve.json Inspector & NDJSON Ingest */}
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
          <div>
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <FileCode2 className="h-4 w-4 text-amber-400" />
              Suricata `eve.json` Telemetry Stream
            </h3>
            <p className="text-xs text-slate-400">
              Live NDJSON alerts written by hybrid sensor or pasted from `/var/log/suricata/eve.json`
            </p>
          </div>

          <div className="space-y-2 max-h-80 overflow-y-auto pr-1">
            {eveEvents.length === 0 ? (
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-4 text-xs text-slate-500">
                No `eve.json` alerts yet — trigger an attack in Live Monitor or paste NDJSON below.
              </div>
            ) : (
              eveEvents.map((ev, idx) => (
                <div
                  key={`${ev.timestamp}-${idx}`}
                  className="rounded-lg border border-slate-800 bg-slate-950/70 p-2.5 text-xs"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-amber-300">
                      {ev.signature || ev.event_type.toUpperCase()}
                    </span>
                    <span className="font-mono text-[10px] text-slate-400">{ev.action}</span>
                  </div>
                  <div className="mt-1 font-mono text-[11px] text-slate-400">
                    {ev.src_ip}:{ev.src_port} → {ev.dst_ip}:{ev.dst_port} ({ev.protocol}) · SID{' '}
                    {ev.signature_id ?? 'N/A'}
                  </div>
                </div>
              ))
            )}
          </div>

          <div className="border-t border-slate-800 pt-3 space-y-2">
            <label className="block text-xs font-semibold text-slate-300 flex items-center gap-1.5">
              <Radio className="h-3.5 w-3.5 text-emerald-400" />
              Ingest External `eve.json` NDJSON Lines
            </label>
            <textarea
              rows={3}
              placeholder='{"timestamp":"2026-11-27T22:00:00Z","event_type":"alert","src_ip":"192.168.1.5","dest_ip":"172.16.24.161","proto":"TCP","alert":{"signature":"Test Alert","signature_id":1000001,"severity":1}}'
              value={eveInput}
              onChange={(e) => setEveInput(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 p-2.5 font-mono text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
            />
            <button
              onClick={handleIngestEve}
              className="rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3.5 py-1.5 text-xs font-semibold text-emerald-300 hover:bg-emerald-500/25 cursor-pointer"
            >
              Parse & Inspect NDJSON
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
