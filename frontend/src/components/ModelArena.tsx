import { useEffect, useState } from 'react';
import { Activity, Award, BarChart3, Layers, RefreshCw, TrendingUp, Upload } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../api';
import type { BenchmarkReport, DriftReport, ModelMetric } from '../types';

interface Props {
  benchmark: BenchmarkReport;
  onUpdated: (b: BenchmarkReport) => void;
  theme: 'natural' | 'charcoal';
}

export function ModelArena({ benchmark, onUpdated, theme }: Props) {
  const [mode, setMode] = useState<'full' | 'selected'>('full');
  const [selectedModelIdx, setSelectedModelIdx] = useState(5);
  const [retraining, setRetraining] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [drift, setDrift] = useState<DriftReport | null>(null);

  const loadDrift = async () => {
    try {
      const res = await api.getDrift();
      setDrift(res);
    } catch {
      // ignore optional drift poll failure
    }
  };

  useEffect(() => {
    void loadDrift();
  }, []);

  const models: ModelMetric[] =
    mode === 'full' ? benchmark.full_feature_models : benchmark.selected_feature_models;
  const activeModel = models[selectedModelIdx] ?? models[0];
  const classes = benchmark.dataset.classes;

  const handleRetrain = async () => {
    setRetraining(true);
    setError(null);
    try {
      const updated = await api.retrainModels(1.0);
      onUpdated(updated);
      void loadDrift();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Retrain failed');
    } finally {
      setRetraining(false);
    }
  };

  const handleTrainCsv = async (file: File) => {
    setRetraining(true);
    setError(null);
    try {
      const updated = await api.trainFromCsv(file);
      onUpdated(updated);
      void loadDrift();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'CSV training failed');
    } finally {
      setRetraining(false);
    }
  };

  const chartData = models.map((m) => ({
    name: m.name.replace(' Ensemble', ''),
    Accuracy: +(m.accuracy * 100).toFixed(2),
    F1_Macro: +(m.f1_macro * 100).toFixed(2),
    TPR: +(m.tpr * 100).toFixed(2),
  }));

  const maxCell = Math.max(1, ...activeModel.confusion_matrix.flatMap((row) => row));
  const gridColor = theme === 'natural' ? '#e4e8e1' : '#29322f';
  const axisColor = theme === 'natural' ? '#6b7671' : '#8d9a94';
  const tooltipStyle = {
    backgroundColor: theme === 'natural' ? '#ffffff' : '#1b211f',
    borderColor: theme === 'natural' ? '#d5dcd2' : '#36413d',
    borderRadius: 10,
    color: theme === 'natural' ? '#18211e' : '#edf1ef',
    fontSize: 12,
  };

  const rocData =
    activeModel.roc_curve && activeModel.roc_curve.length > 0
      ? activeModel.roc_curve
      : [
          { fpr: 0, tpr: 0 },
          { fpr: Math.max(0.005, activeModel.fpr), tpr: activeModel.tpr },
          { fpr: 1, tpr: 1 },
        ];

  return (
    <div className="space-y-6">
      {error && (
        <div className="rounded-xl border border-rose-600/30 bg-rose-500/10 p-3 text-xs text-rose-700 dark:text-rose-300">
          {error}
        </div>
      )}

      {/* Header & Controls */}
      <div className="nat-card flex flex-wrap items-center justify-between gap-4 rounded-xl p-5">
        <div>
          <h2 className="text-base font-bold nat-text flex items-center gap-2">
            <Award className="h-5 w-5 text-emerald-700" />
            Leak-Free ML Benchmark Arena ({benchmark.dataset.name})
          </h2>
          <p className="mt-1 text-xs nat-text-muted">
            {benchmark.dataset.total_samples.toLocaleString()} flows · Train{' '}
            {benchmark.dataset.train_samples.toLocaleString()} / Test{' '}
            {benchmark.dataset.test_samples.toLocaleString()} · Stratified Split + Train-Only MinMax & SMOTE + 3-Fold Out-of-Fold Stacking
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <div className="nat-subtle inline-flex rounded-lg p-1 text-xs">
            <button
              onClick={() => setMode('full')}
              className={`rounded-md px-3 py-1.5 font-medium transition cursor-pointer ${
                mode === 'full' ? 'bg-emerald-700 text-white' : 'nat-text-secondary'
              }`}
            >
              All {benchmark.dataset.total_features} Features
            </button>
            <button
              onClick={() => setMode('selected')}
              className={`rounded-md px-3 py-1.5 font-medium transition cursor-pointer ${
                mode === 'selected' ? 'bg-emerald-700 text-white' : 'nat-text-secondary'
              }`}
            >
              Top 90% ({benchmark.dataset.selected_features_count} Features)
            </button>
          </div>

          <label className="nat-subtle inline-flex items-center gap-1.5 rounded-lg px-3 py-2 text-xs font-semibold nat-text-secondary hover:opacity-80 cursor-pointer">
            <Upload className="h-3.5 w-3.5 text-emerald-700" />
            Train on Labeled CSV
            <input
              type="file"
              accept=".csv"
              className="hidden"
              disabled={retraining}
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) void handleTrainCsv(f);
              }}
            />
          </label>

          <button
            onClick={() => void handleRetrain()}
            disabled={retraining}
            className="inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-semibold text-white cursor-pointer disabled:opacity-50"
            style={{ backgroundColor: 'var(--accent-primary)' }}
          >
            <RefreshCw className={`h-3.5 w-3.5 ${retraining ? 'animate-spin' : ''}`} />
            {retraining ? 'Training Suite...' : 'Retrain Live'}
          </button>
        </div>
      </div>

      {/* Leaderboard + BarChart */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        <div className="nat-card rounded-xl p-5 overflow-x-auto">
          <h3 className="text-sm font-semibold nat-text mb-3">
            Model Leaderboard ({mode === 'full' ? 'Full Feature Set' : 'Feature-Selected Set'})
          </h3>
          <table className="w-full text-left text-xs tabular-nums">
            <thead>
              <tr className="border-b nat-text-muted" style={{ borderColor: 'var(--border-soft)' }}>
                <th className="py-2 pr-3">Model</th>
                <th className="py-2 px-2">Acc</th>
                <th className="py-2 px-2">F1 Mac</th>
                <th className="py-2 px-2">TPR</th>
                <th className="py-2 px-2">FPR</th>
                <th className="py-2 px-2">ROC-AUC</th>
                <th className="py-2 pl-2">Time</th>
              </tr>
            </thead>
            <tbody>
              {models.map((m, idx) => (
                <tr
                  key={m.name}
                  onClick={() => setSelectedModelIdx(idx)}
                  className="border-b cursor-pointer transition"
                  style={{
                    borderColor: 'var(--border-soft)',
                    backgroundColor: idx === selectedModelIdx ? 'var(--accent-soft)' : 'transparent',
                  }}
                >
                  <td className="py-2.5 pr-3 font-semibold nat-text flex items-center gap-2">
                    {m.name === 'Stacking Ensemble' && <Layers className="h-3.5 w-3.5 text-emerald-700 shrink-0" />}
                    {m.name}
                  </td>
                  <td className="py-2.5 px-2 font-mono text-emerald-700 dark:text-emerald-300">
                    {(m.accuracy * 100).toFixed(2)}%
                  </td>
                  <td className="py-2.5 px-2 font-mono nat-text-secondary">{(m.f1_macro * 100).toFixed(2)}%</td>
                  <td className="py-2.5 px-2 font-mono text-teal-700 dark:text-teal-300">{(m.tpr * 100).toFixed(2)}%</td>
                  <td className="py-2.5 px-2 font-mono text-amber-700 dark:text-amber-300">{(m.fpr * 100).toFixed(2)}%</td>
                  <td className="py-2.5 px-2 font-mono nat-text-secondary">
                    {m.roc_auc ? `${(m.roc_auc * 100).toFixed(2)}%` : '—'}
                  </td>
                  <td className="py-2.5 pl-2 font-mono nat-text-muted">{m.train_seconds}s</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="mt-3 text-[11px] nat-text-muted">
            Click any model row to inspect its confusion matrix, ROC curve, and per-class metrics below.
          </p>
        </div>

        <div className="nat-card rounded-xl p-5">
          <h3 className="text-sm font-semibold nat-text mb-3 flex items-center gap-2">
            <BarChart3 className="h-4 w-4 text-emerald-700" />
            Accuracy vs Macro-F1 vs Detection Rate (TPR)
          </h3>
          <div className="h-72">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartData}>
                <CartesianGrid strokeDasharray="3 3" stroke={gridColor} />
                <XAxis dataKey="name" stroke={axisColor} fontSize={11} />
                <YAxis domain={[75, 100]} stroke={axisColor} fontSize={11} />
                <Tooltip contentStyle={tooltipStyle} />
                <Bar dataKey="Accuracy" fill="#1b6b56" radius={[4, 4, 0, 0]} />
                <Bar dataKey="F1_Macro" fill="#0f766e" radius={[4, 4, 0, 0]} />
                <Bar dataKey="TPR" fill="#b45309" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Confusion Matrix + Feature Importance */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <div className="nat-card xl:col-span-2 rounded-xl p-5 overflow-x-auto">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold nat-text">
              Confusion Matrix — <span className="text-emerald-700 dark:text-emerald-300">{activeModel.name}</span>
            </h3>
            <span className="text-xs nat-text-muted">Rows: True · Cols: Predicted</span>
          </div>

          <table className="w-full border-collapse text-[11px] tabular-nums">
            <thead>
              <tr>
                <th className="p-1.5 text-left nat-text-muted">True \ Pred</th>
                {classes.map((c) => (
                  <th key={c} className="p-1.5 text-center nat-text-secondary font-medium">
                    {c}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {activeModel.confusion_matrix.map((row, rIdx) => (
                <tr key={classes[rIdx]}>
                  <td className="p-1.5 font-semibold nat-text-secondary">{classes[rIdx]}</td>
                  {row.map((val, cIdx) => {
                    const intensity = Math.min(1, val / Math.max(1, maxCell * 0.65));
                    const isDiag = rIdx === cIdx;
                    const bg = isDiag
                      ? `rgba(27, 107, 86, ${0.14 + intensity * 0.65})`
                      : val > 0
                      ? `rgba(194, 65, 12, ${0.15 + Math.min(0.55, val / 40)})`
                      : 'transparent';
                    return (
                      <td
                        key={cIdx}
                        style={{ backgroundColor: bg, borderColor: 'var(--border-soft)' }}
                        className={`border p-2 text-center font-mono ${isDiag && intensity > 0.45 ? 'text-white font-semibold' : 'nat-text'}`}
                      >
                        {val}
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>

          <h4 className="mt-5 mb-2 text-xs font-semibold nat-text-secondary">Per-Class Classification Report</h4>
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-4 lg:grid-cols-7">
            {activeModel.per_class.map((pc) => (
              <div key={pc.label} className="nat-elevated rounded-lg p-2.5 text-xs">
                <div className="font-semibold nat-text truncate">{pc.label}</div>
                <div className="mt-1 text-[11px] nat-text-muted">
                  F1: <span className="text-emerald-700 dark:text-emerald-300 font-mono">{(pc.f1_score * 100).toFixed(1)}%</span>
                </div>
                <div className="text-[11px] nat-text-muted">
                  Rec: <span className="text-teal-700 dark:text-teal-300 font-mono">{(pc.recall * 100).toFixed(1)}%</span>
                </div>
                <div className="text-[10px] nat-text-muted">n={pc.support}</div>
              </div>
            ))}
          </div>
        </div>

        <div className="nat-card rounded-xl p-5">
          <h3 className="text-sm font-semibold nat-text mb-1">Top Feature Importances</h3>
          <p className="text-xs nat-text-muted mb-4">Ensemble average across DT, RF, ET, XGBoost & LightGBM</p>
          <div className="space-y-2.5 max-h-[420px] overflow-y-auto pr-1">
            {benchmark.feature_importance.slice(0, 14).map((fi) => {
              const isSelected = benchmark.dataset.selected_features.includes(fi.feature);
              const pct = Math.min(100, fi.importance * 600);
              return (
                <div key={fi.feature} className="text-xs">
                  <div className="flex justify-between mb-1">
                    <span className="nat-text-secondary truncate pr-2">
                      {fi.feature}
                      {isSelected && (
                        <span className="ml-1.5 rounded bg-emerald-500/15 px-1 text-[9px] font-semibold text-emerald-800 dark:text-emerald-300">
                          TOP 90%
                        </span>
                      )}
                    </span>
                    <span className="font-mono nat-text-muted tabular-nums">{fi.importance.toFixed(4)}</span>
                  </div>
                  <div className="h-1.5 w-full rounded-full overflow-hidden" style={{ backgroundColor: 'var(--bg-subtle)' }}>
                    <div className="h-full rounded-full" style={{ width: `${pct}%`, backgroundColor: 'var(--accent-primary)' }} />
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* ROC Curve + Live Feature Drift Monitor */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        <div className="nat-card rounded-xl p-5">
          <div className="flex items-center justify-between mb-3">
            <div>
              <h3 className="text-sm font-semibold nat-text flex items-center gap-2">
                <TrendingUp className="h-4 w-4 text-emerald-700" />
                Macro ROC Curve — {activeModel.name}
              </h3>
              <p className="text-xs nat-text-muted">
                {activeModel.roc_auc
                  ? `ROC-AUC ${(activeModel.roc_auc * 100).toFixed(2)}% · PR-AUC ${((activeModel.pr_auc ?? 0) * 100).toFixed(2)}%`
                  : 'Retrain live to compute full multi-threshold ROC/PR curves'}
              </p>
            </div>
          </div>
          <div className="h-60">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={rocData}>
                <CartesianGrid strokeDasharray="3 3" stroke={gridColor} />
                <XAxis dataKey="fpr" stroke={axisColor} fontSize={11} label={{ value: 'False Positive Rate', position: 'insideBottom', offset: -2, fontSize: 10 }} />
                <YAxis domain={[0, 1]} stroke={axisColor} fontSize={11} />
                <Tooltip contentStyle={tooltipStyle} />
                <Line type="monotone" dataKey="tpr" name="True Positive Rate" stroke="#1b6b56" strokeWidth={2.5} dot={false} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="nat-card rounded-xl p-5">
          <div className="flex items-center justify-between mb-3">
            <div>
              <h3 className="text-sm font-semibold nat-text flex items-center gap-2">
                <Activity className="h-4 w-4 text-amber-700" />
                Live Feature Drift Monitor
              </h3>
              <p className="text-xs nat-text-muted">
                Compares recent live flows against benign training baseline
              </p>
            </div>
            <button
              onClick={() => void loadDrift()}
              className="nat-subtle rounded-lg px-2.5 py-1 text-xs font-medium nat-text-secondary cursor-pointer"
            >
              Refresh
            </button>
          </div>

          {drift && (
            <div className="space-y-3">
              <div className="flex items-center justify-between nat-elevated rounded-lg p-3 text-xs">
                <span>
                  Status: <strong className="nat-text">{drift.status}</strong> ({drift.sample_count} flows buffered)
                </span>
                <span className="font-mono font-semibold text-emerald-700 dark:text-emerald-300">
                  Avg |z| = {drift.overall_drift_score}
                </span>
              </div>
              <div className="max-h-44 overflow-y-auto space-y-1.5 pr-1">
                {drift.features.map((f) => (
                  <div key={f.feature} className="nat-elevated rounded-lg px-3 py-2 flex items-center justify-between text-xs">
                    <span className="nat-text-secondary truncate pr-2">{f.feature}</span>
                    <div className="flex items-center gap-2 shrink-0 font-mono">
                      <span className="nat-text-muted">z={f.z_shift}</span>
                      <span
                        className={`rounded px-1.5 py-0.5 text-[10px] font-bold ${
                          f.status === 'DRIFT'
                            ? 'bg-rose-500/15 text-rose-700 dark:text-rose-300'
                            : f.status === 'WATCH'
                            ? 'bg-amber-500/15 text-amber-800 dark:text-amber-300'
                            : 'bg-emerald-500/15 text-emerald-800 dark:text-emerald-300'
                        }`}
                      >
                        {f.status}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
