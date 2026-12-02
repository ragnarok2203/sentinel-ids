import { useState } from 'react';
import { FileSpreadsheet, Microscope, Play, ShieldAlert, Upload } from 'lucide-react';
import { api } from '../api';

const PRESETS: Record<string, Record<string, number>> = {
  Benign_HTTPS: {
    'Destination Port': 443,
    'Flow Duration': 210000,
    'Total Fwd Packets': 14,
    'Total Backward Packets': 16,
    'Fwd Packet Length Mean': 185,
    'Bwd Packet Length Min': 44,
    'Bwd Packet Length Mean': 420,
    'Bwd Packet Length Std': 180,
    'Flow Bytes/s': 44000,
    'Flow Packets/s': 142,
    'Average Packet Size': 310,
    'Avg Bwd Segment Size': 420,
    'SYN Flag Count': 1,
    'RST Flag Count': 0,
    'PSH Flag Count': 1,
    'URG Flag Count': 0,
    'Init_Win_bytes_forward': 29200,
    'Init_Win_bytes_backward': 64240,
  },
  DoS_XMAS_Flood: {
    'Destination Port': 80,
    'Flow Duration': 42000,
    'Total Fwd Packets': 240,
    'Total Backward Packets': 4,
    'Fwd Packet Length Mean': 54,
    'Bwd Packet Length Min': 6,
    'Bwd Packet Length Mean': 880,
    'Bwd Packet Length Std': 540,
    'Flow Bytes/s': 390000,
    'Flow Packets/s': 5800,
    'Average Packet Size': 67,
    'Avg Bwd Segment Size': 880,
    'SYN Flag Count': 12,
    'FIN Flag Count': 1,
    'RST Flag Count': 1,
    'PSH Flag Count': 1,
    'URG Flag Count': 1,
    'Init_Win_bytes_forward': 512,
    'Init_Win_bytes_backward': 0,
  },
  PortScan_Recon: {
    'Destination Port': 22445,
    'Flow Duration': 1800,
    'Total Fwd Packets': 2,
    'Total Backward Packets': 1,
    'Fwd Packet Length Mean': 44,
    'Bwd Packet Length Min': 24,
    'Bwd Packet Length Mean': 40,
    'Bwd Packet Length Std': 12,
    'Flow Bytes/s': 71000,
    'Flow Packets/s': 1666,
    'Average Packet Size': 42,
    'Avg Bwd Segment Size': 40,
    'SYN Flag Count': 1,
    'RST Flag Count': 1,
    'PSH Flag Count': 0,
    'URG Flag Count': 0,
    'Init_Win_bytes_forward': 1024,
    'Init_Win_bytes_backward': 0,
  },
};

const EDITABLE_KEYS = Object.keys(PRESETS.DoS_XMAS_Flood);

export function FlowAnalyzer() {
  const [features, setFeatures] = useState<Record<string, number>>(PRESETS.DoS_XMAS_Flood);
  const [flowResult, setFlowResult] = useState<Awaited<ReturnType<typeof api.predictFlow>> | null>(null);
  const [loadingFlow, setLoadingFlow] = useState(false);

  const [csvResult, setCsvResult] = useState<Awaited<ReturnType<typeof api.analyzeCsv>> | null>(null);
  const [loadingCsv, setLoadingCsv] = useState(false);
  const [csvError, setCsvError] = useState<string | null>(null);

  const runFlowInspect = async () => {
    setLoadingFlow(true);
    try {
      const res = await api.predictFlow('TCP', features);
      setFlowResult(res);
    } finally {
      setLoadingFlow(false);
    }
  };

  const handleFileUpload = async (file: File) => {
    setLoadingCsv(true);
    setCsvError(null);
    try {
      const res = await api.analyzeCsv(file);
      setCsvResult(res);
    } catch (err) {
      setCsvError(err instanceof Error ? err.message : 'Upload failed');
    } finally {
      setLoadingCsv(false);
    }
  };

  return (
    <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
      {/* Single Packet Flow Inspector */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <Microscope className="h-4 w-4 text-cyan-400" />
              Deep Flow Inspector & Explainability
            </h3>
            <p className="text-xs text-slate-400">Test any network flow vector against Stacking ML + Isolation Forest + Suricata</p>
          </div>
          <div className="flex gap-1.5">
            {Object.keys(PRESETS).map((name) => (
              <button
                key={name}
                onClick={() => setFeatures(PRESETS[name])}
                className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1 text-[11px] text-slate-300 hover:border-cyan-500/50 hover:text-white cursor-pointer"
              >
                {name.replace('_', ' ')}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3">
          {EDITABLE_KEYS.map((k) => (
            <label key={k} className="block rounded-lg border border-slate-800 bg-slate-950/70 p-2">
              <span className="block truncate text-[10px] text-slate-400">{k}</span>
              <input
                type="number"
                value={features[k] ?? 0}
                onChange={(e) =>
                  setFeatures((prev) => ({ ...prev, [k]: Number(e.target.value) }))
                }
                className="mt-1 w-full bg-transparent font-mono text-xs text-white focus:outline-none"
              />
            </label>
          ))}
        </div>

        <button
          onClick={runFlowInspect}
          disabled={loadingFlow}
          className="inline-flex items-center gap-2 rounded-lg bg-cyan-500 px-4 py-2 text-xs font-bold text-slate-950 hover:bg-cyan-400 cursor-pointer disabled:opacity-50"
        >
          <Play className="h-3.5 w-3.5" />
          {loadingFlow ? 'Inspecting Flow...' : 'Run Hybrid Inspection'}
        </button>

        {flowResult && (
          <div className="rounded-lg border border-slate-800 bg-slate-950/90 p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <ShieldAlert className={`h-5 w-5 ${flowResult.attack_class === 'BENIGN' ? 'text-emerald-400' : 'text-rose-400'}`} />
                <span className="text-base font-bold text-white">{flowResult.attack_class}</span>
                {flowResult.is_zero_day_anomaly && (
                  <span className="rounded bg-amber-500/20 px-2 py-0.5 text-[10px] font-bold text-amber-300">
                    ZERO-DAY ANOMALY
                  </span>
                )}
              </div>
              <div className="text-xs font-mono text-slate-300">
                Confidence {(flowResult.confidence * 100).toFixed(2)}% · Anomaly {flowResult.anomaly_score}
              </div>
            </div>

            {flowResult.suricata_match && (
              <div className="rounded border border-rose-500/30 bg-rose-500/10 p-2.5 text-xs text-rose-200">
                <strong>Suricata SID {flowResult.suricata_match.sid}</strong> ({flowResult.suricata_match.action.toUpperCase()}):{' '}
                {flowResult.suricata_match.msg}
              </div>
            )}

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 text-xs">
              <div>
                <div className="font-semibold text-slate-300 mb-1">Base Learner Consensus</div>
                <div className="space-y-1">
                  {Object.entries(flowResult.base_model_votes).map(([model, vote]) => (
                    <div key={model} className="flex justify-between text-slate-400">
                      <span>{model}</span>
                      <span className="font-mono text-cyan-300">{vote}</span>
                    </div>
                  ))}
                </div>
              </div>
              <div>
                <div className="font-semibold text-slate-300 mb-1">Top Feature Attributions</div>
                <div className="space-y-1">
                  {flowResult.top_contributing_features.slice(0, 5).map((f) => (
                    <div key={f.feature} className="flex justify-between text-slate-400">
                      <span className="truncate pr-2">{f.feature}</span>
                      <span className="font-mono text-amber-300">z={f.z_deviation}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Batch CSV Flow Analyzer */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
        <div>
          <h3 className="text-sm font-semibold text-white flex items-center gap-2">
            <FileSpreadsheet className="h-4 w-4 text-emerald-400" />
            Batch CICIDS2017 CSV Threat Analyzer
          </h3>
          <p className="text-xs text-slate-400">
            Upload any CICIDS2017 or exported flow CSV (up to 5,000 rows) for Stacking ML + Zero-Day classification
          </p>
        </div>

        <label className="flex flex-col items-center justify-center rounded-xl border-2 border-dashed border-slate-700 bg-slate-950/60 p-8 text-center transition hover:border-cyan-500/60 cursor-pointer">
          <Upload className="h-8 w-8 text-cyan-400 mb-2" />
          <span className="text-sm font-semibold text-slate-200">
            {loadingCsv ? 'Analyzing CSV Flows...' : 'Click to upload .CSV flow capture'}
          </span>
          <span className="mt-1 text-xs text-slate-500">
            Auto-aligns CICIDS2017 headers & handles NaN / Infinity safely
          </span>
          <input
            type="file"
            accept=".csv"
            className="hidden"
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) handleFileUpload(f);
            }}
          />
        </label>

        {csvError && (
          <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-300">
            {csvError}
          </div>
        )}

        {csvResult && (
          <div className="space-y-4 rounded-lg border border-slate-800 bg-slate-950/80 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <span className="font-semibold text-white">{csvResult.filename}</span>
              <span className="text-slate-400">
                {csvResult.rows_analyzed} flows · {csvResult.zero_day_anomalies} zero-day anomalies
                {csvResult.ground_truth_accuracy !== null && (
                  <strong className="ml-2 text-emerald-300">
                    Ground-Truth Acc: {(csvResult.ground_truth_accuracy * 100).toFixed(2)}%
                  </strong>
                )}
              </span>
            </div>

            <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
              {Object.entries(csvResult.class_summary).map(([cls, count]) => (
                <div key={cls} className="rounded border border-slate-800 bg-slate-900 p-2 text-xs">
                  <div className="text-slate-400">{cls}</div>
                  <div className="text-lg font-bold text-white">{count}</div>
                </div>
              ))}
            </div>

            <div className="max-h-60 overflow-y-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400">
                    <th className="py-1.5">Row</th>
                    <th className="py-1.5">Predicted Class</th>
                    <th className="py-1.5">Confidence</th>
                    <th className="py-1.5">Anomaly</th>
                  </tr>
                </thead>
                <tbody>
                  {csvResult.sample_predictions.map((p) => (
                    <tr key={p.row_index} className="border-b border-slate-800/50 text-slate-300">
                      <td className="py-1.5 font-mono">#{p.row_index}</td>
                      <td className="py-1.5 font-semibold text-white">{p.predicted_class}</td>
                      <td className="py-1.5 font-mono">{(p.confidence * 100).toFixed(1)}%</td>
                      <td className="py-1.5 font-mono">{p.anomaly_score}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
