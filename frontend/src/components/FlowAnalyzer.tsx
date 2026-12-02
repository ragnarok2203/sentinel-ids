import { useState } from 'react';
import { Download, FileSpreadsheet, Microscope, Network, Play, ShieldAlert, Upload } from 'lucide-react';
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
    'FIN Flag Count': 0,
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

type BatchResult =
  | {
      kind: 'csv';
      data: Awaited<ReturnType<typeof api.analyzeCsv>>;
    }
  | {
      kind: 'pcap';
      data: Awaited<ReturnType<typeof api.analyzePcap>>;
    };

export function FlowAnalyzer() {
  const [features, setFeatures] = useState<Record<string, number>>(PRESETS.DoS_XMAS_Flood);
  const [flowResult, setFlowResult] = useState<Awaited<ReturnType<typeof api.predictFlow>> | null>(null);
  const [loadingFlow, setLoadingFlow] = useState(false);
  const [flowError, setFlowError] = useState<string | null>(null);

  const [batchResult, setBatchResult] = useState<BatchResult | null>(null);
  const [loadingBatch, setLoadingBatch] = useState(false);
  const [batchError, setBatchError] = useState<string | null>(null);

  const runFlowInspect = async () => {
    setLoadingFlow(true);
    setFlowError(null);
    try {
      const res = await api.predictFlow('TCP', features);
      setFlowResult(res);
    } catch (err) {
      setFlowError(err instanceof Error ? err.message : 'Flow inspection failed');
    } finally {
      setLoadingFlow(false);
    }
  };

  const handleFileUpload = async (file: File) => {
    setLoadingBatch(true);
    setBatchError(null);
    try {
      const lower = file.name.toLowerCase();
      if (lower.endsWith('.pcap') || lower.endsWith('.pcapng')) {
        const res = await api.analyzePcap(file);
        setBatchResult({ kind: 'pcap', data: res });
      } else {
        const res = await api.analyzeCsv(file);
        setBatchResult({ kind: 'csv', data: res });
      }
    } catch (err) {
      setBatchError(err instanceof Error ? err.message : 'Upload failed');
    } finally {
      setLoadingBatch(false);
    }
  };

  const downloadPredictionsCsv = () => {
    if (!batchResult) return;
    let csv = '';
    if (batchResult.kind === 'csv') {
      csv = 'row_index,predicted_class,confidence,anomaly_score,is_zero_day_anomaly\n';
      csv += batchResult.data.sample_predictions
        .map((p) => `${p.row_index},${p.predicted_class},${p.confidence},${p.anomaly_score},${p.is_zero_day_anomaly}`)
        .join('\n');
    } else {
      csv = 'row_index,src_ip,src_port,dst_ip,dst_port,protocol,predicted_class,confidence,anomaly_score,suricata_sid,country\n';
      csv += batchResult.data.sample_predictions
        .map(
          (p) =>
            `${p.row_index},${p.src_ip},${p.src_port},${p.dst_ip},${p.dst_port},${p.protocol},${p.predicted_class},${p.confidence},${p.anomaly_score},${p.suricata_sid ?? ''},${p.intel.country}`
        )
        .join('\n');
    }
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${batchResult.data.filename}_predictions.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
      {/* Single Packet Flow Inspector */}
      <div className="nat-card rounded-xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold nat-text flex items-center gap-2">
              <Microscope className="h-4 w-4 text-emerald-700" />
              Deep Flow Inspector & Explainability
            </h3>
            <p className="text-xs nat-text-muted">Test any network flow vector against Stacking ML + Isolation Forest + Suricata</p>
          </div>
          <div className="flex gap-1.5">
            {Object.keys(PRESETS).map((name) => (
              <button
                key={name}
                onClick={() => setFeatures(PRESETS[name])}
                className="nat-subtle rounded-md px-2.5 py-1 text-[11px] nat-text-secondary hover:opacity-80 cursor-pointer"
              >
                {name.replace('_', ' ')}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3">
          {EDITABLE_KEYS.map((k) => (
            <label key={k} className="nat-elevated block rounded-lg p-2">
              <span className="block truncate text-[10px] nat-text-muted">{k}</span>
              <input
                type="number"
                value={features[k] ?? 0}
                onChange={(e) => setFeatures((prev) => ({ ...prev, [k]: Number(e.target.value) }))}
                className="mt-1 w-full bg-transparent font-mono text-xs nat-text focus:outline-none tabular-nums"
              />
            </label>
          ))}
        </div>

        <button
          onClick={() => void runFlowInspect()}
          disabled={loadingFlow}
          className="inline-flex items-center gap-2 rounded-lg px-4 py-2 text-xs font-bold text-white cursor-pointer disabled:opacity-50"
          style={{ backgroundColor: 'var(--accent-primary)' }}
        >
          <Play className="h-3.5 w-3.5" />
          {loadingFlow ? 'Inspecting Flow...' : 'Run Hybrid Inspection'}
        </button>

        {flowError && (
          <div className="rounded-lg border border-rose-600/30 bg-rose-500/10 p-3 text-xs text-rose-700 dark:text-rose-300">
            {flowError}
          </div>
        )}

        {flowResult && (
          <div className="nat-elevated rounded-lg p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <ShieldAlert className={`h-5 w-5 ${flowResult.attack_class === 'BENIGN' ? 'text-emerald-700' : 'text-rose-700'}`} />
                <span className="text-base font-bold nat-text">{flowResult.attack_class}</span>
                {flowResult.is_zero_day_anomaly && (
                  <span className="rounded bg-amber-500/15 px-2 py-0.5 text-[10px] font-bold text-amber-800 dark:text-amber-300">
                    ZERO-DAY ANOMALY
                  </span>
                )}
              </div>
              <div className="text-xs font-mono nat-text-secondary tabular-nums">
                Confidence {(flowResult.confidence * 100).toFixed(2)}% · Anomaly {flowResult.anomaly_score}
              </div>
            </div>

            {flowResult.suricata_match && (
              <div className="rounded border border-rose-600/30 bg-rose-500/10 p-2.5 text-xs text-rose-800 dark:text-rose-200">
                <strong>Suricata SID {flowResult.suricata_match.sid}</strong> ({flowResult.suricata_match.action.toUpperCase()}):{' '}
                {flowResult.suricata_match.msg}
              </div>
            )}

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 text-xs">
              <div>
                <div className="font-semibold nat-text-secondary mb-1">Base Learner Consensus</div>
                <div className="space-y-1">
                  {Object.entries(flowResult.base_model_votes).map(([model, vote]) => (
                    <div key={model} className="flex justify-between nat-text-muted">
                      <span>{model}</span>
                      <span className="font-mono text-emerald-800 dark:text-emerald-300">{vote}</span>
                    </div>
                  ))}
                </div>
              </div>
              <div>
                <div className="font-semibold nat-text-secondary mb-1">Top Feature Attributions</div>
                <div className="space-y-1">
                  {flowResult.top_contributing_features.slice(0, 5).map((f) => (
                    <div key={f.feature} className="flex justify-between nat-text-muted">
                      <span className="truncate pr-2">{f.feature}</span>
                      <span className="font-mono text-amber-800 dark:text-amber-300">z={f.z_deviation}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Batch CSV & PCAP/PCAPNG Analyzer */}
      <div className="nat-card rounded-xl p-5 space-y-4">
        <div className="flex items-start justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold nat-text flex items-center gap-2">
              <FileSpreadsheet className="h-4 w-4 text-emerald-700" />
              Batch PCAP & CICIDS2017 CSV Analyzer
            </h3>
            <p className="text-xs nat-text-muted">
              Upload `.pcap` / `.pcapng` packet captures or `.csv` flow exports (up to 5,000 flows)
            </p>
          </div>
          {batchResult && (
            <button
              onClick={downloadPredictionsCsv}
              className="nat-subtle inline-flex items-center gap-1 rounded-lg px-2.5 py-1.5 text-xs font-medium nat-text-secondary hover:opacity-80 cursor-pointer"
            >
              <Download className="h-3.5 w-3.5" /> Export
            </button>
          )}
        </div>

        <label
          className="nat-elevated flex flex-col items-center justify-center rounded-xl border-2 border-dashed p-8 text-center transition hover:opacity-90 cursor-pointer"
          style={{ borderColor: 'var(--border-strong)' }}
        >
          <div className="flex items-center gap-2 mb-2">
            <Upload className="h-7 w-7 text-emerald-700" />
            <Network className="h-6 w-6 text-teal-700" />
          </div>
          <span className="text-sm font-semibold nat-text">
            {loadingBatch ? 'Extracting Flows & Running Hybrid Inference...' : 'Upload .PCAP / .PCAPNG or .CSV Capture'}
          </span>
          <span className="mt-1 text-xs nat-text-muted">
            Extracts 28 bidirectional flow features from raw packets or aligns CICIDS2017 CSV headers automatically
          </span>
          <input
            type="file"
            accept=".csv,.pcap,.pcapng"
            className="hidden"
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) void handleFileUpload(f);
            }}
          />
        </label>

        {batchError && (
          <div className="rounded-lg border border-rose-600/30 bg-rose-500/10 p-3 text-xs text-rose-700 dark:text-rose-300">
            {batchError}
          </div>
        )}

        {batchResult && (
          <div className="nat-elevated space-y-4 rounded-lg p-4">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <span className="font-semibold nat-text">{batchResult.data.filename}</span>
              <span className="nat-text-secondary tabular-nums">
                {batchResult.kind === 'csv'
                  ? `${batchResult.data.rows_analyzed} flows · ${batchResult.data.zero_day_anomalies} zero-day anomalies`
                  : `${batchResult.data.flows_analyzed} flows · ${batchResult.data.suricata_hits} Suricata hits · ${batchResult.data.zero_day_anomalies} zero-day`}
                {batchResult.kind === 'csv' && batchResult.data.ground_truth_accuracy !== null && (
                  <strong className="ml-2 text-emerald-700 dark:text-emerald-300">
                    Ground-Truth Acc: {(batchResult.data.ground_truth_accuracy * 100).toFixed(2)}%
                  </strong>
                )}
              </span>
            </div>

            <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
              {Object.entries(batchResult.data.class_summary).map(([cls, count]) => (
                <div key={cls} className="nat-card rounded-lg p-2.5 text-xs">
                  <div className="nat-text-muted">{cls}</div>
                  <div className="text-lg font-bold nat-text tabular-nums">{count}</div>
                </div>
              ))}
            </div>

            <div className="max-h-64 overflow-y-auto">
              <table className="w-full text-left text-xs tabular-nums">
                <thead>
                  <tr className="border-b nat-text-muted" style={{ borderColor: 'var(--border-soft)' }}>
                    <th className="py-1.5">Flow</th>
                    {batchResult.kind === 'pcap' && <th className="py-1.5">Endpoints</th>}
                    <th className="py-1.5">Predicted</th>
                    <th className="py-1.5">Confidence</th>
                    <th className="py-1.5">Anomaly</th>
                  </tr>
                </thead>
                <tbody>
                  {batchResult.kind === 'csv'
                    ? batchResult.data.sample_predictions.map((p) => (
                        <tr key={p.row_index} className="border-b nat-text-secondary" style={{ borderColor: 'var(--border-soft)' }}>
                          <td className="py-1.5 font-mono">#{p.row_index}</td>
                          <td className="py-1.5 font-semibold nat-text">{p.predicted_class}</td>
                          <td className="py-1.5 font-mono">{(p.confidence * 100).toFixed(1)}%</td>
                          <td className="py-1.5 font-mono">{p.anomaly_score}</td>
                        </tr>
                      ))
                    : batchResult.data.sample_predictions.map((p) => (
                        <tr key={p.row_index} className="border-b nat-text-secondary" style={{ borderColor: 'var(--border-soft)' }}>
                          <td className="py-1.5 font-mono">#{p.row_index}</td>
                          <td className="py-1.5 font-mono text-[11px]">
                            {p.src_ip}:{p.src_port} → {p.dst_ip}:{p.dst_port}
                          </td>
                          <td className="py-1.5 font-semibold nat-text">
                            {p.predicted_class}
                            {p.suricata_sid && (
                              <span className="ml-1.5 text-[10px] font-mono text-amber-700">SID:{p.suricata_sid}</span>
                            )}
                          </td>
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
