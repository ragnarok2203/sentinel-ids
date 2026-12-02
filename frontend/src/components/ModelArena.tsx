import { useState } from 'react';
import { Award, BarChart3, Layers, RefreshCw } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../api';
import type { BenchmarkReport, ModelMetric } from '../types';

interface Props {
  benchmark: BenchmarkReport;
  onUpdated: (b: BenchmarkReport) => void;
}

export function ModelArena({ benchmark, onUpdated }: Props) {
  const [mode, setMode] = useState<'full' | 'selected'>('full');
  const [selectedModelIdx, setSelectedModelIdx] = useState(5); // Default: Stacking Ensemble
  const [retraining, setRetraining] = useState(false);

  const models: ModelMetric[] =
    mode === 'full' ? benchmark.full_feature_models : benchmark.selected_feature_models;
  const activeModel = models[selectedModelIdx] ?? models[0];
  const classes = benchmark.dataset.classes;

  const handleRetrain = async () => {
    setRetraining(true);
    try {
      const updated = await api.retrainModels(1.0);
      onUpdated(updated);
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

  const maxCell = Math.max(
    1,
    ...activeModel.confusion_matrix.flatMap((row) => row)
  );

  return (
    <div className="space-y-6">
      {/* Header & Controls */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <div>
          <h2 className="text-base font-bold text-white flex items-center gap-2">
            <Award className="h-5 w-5 text-cyan-400" />
            Leak-Free ML Benchmark Arena (CICIDS2017 Hybrid)
          </h2>
          <p className="mt-1 text-xs text-slate-400">
            {benchmark.dataset.total_samples.toLocaleString()} flows · Train{' '}
            {benchmark.dataset.train_samples.toLocaleString()} / Test{' '}
            {benchmark.dataset.test_samples.toLocaleString()} · Stratified Split + Train-Only MinMax & SMOTE + 3-Fold Out-of-Fold Stacking
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="inline-flex rounded-lg border border-slate-700 bg-slate-950 p-1 text-xs">
            <button
              onClick={() => setMode('full')}
              className={`rounded-md px-3 py-1.5 font-medium transition cursor-pointer ${
                mode === 'full' ? 'bg-cyan-500 text-slate-950' : 'text-slate-300 hover:text-white'
              }`}
            >
              All {benchmark.dataset.total_features} Features
            </button>
            <button
              onClick={() => setMode('selected')}
              className={`rounded-md px-3 py-1.5 font-medium transition cursor-pointer ${
                mode === 'selected' ? 'bg-cyan-500 text-slate-950' : 'text-slate-300 hover:text-white'
              }`}
            >
              Top 90% Importance ({benchmark.dataset.selected_features_count} Features)
            </button>
          </div>

          <button
            onClick={handleRetrain}
            disabled={retraining}
            className="inline-flex items-center gap-2 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3.5 py-2 text-xs font-semibold text-cyan-300 hover:bg-cyan-500/25 cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${retraining ? 'animate-spin' : ''}`} />
            {retraining ? 'Retraining Suite...' : 'Retrain Live'}
          </button>
        </div>
      </div>

      {/* Model Comparison Table + Chart */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 overflow-x-auto">
          <h3 className="text-sm font-semibold text-white mb-3">
            Model Leaderboard ({mode === 'full' ? 'Full Feature Set' : 'Feature-Selected Set'})
          </h3>
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400">
                <th className="py-2 pr-3">Model</th>
                <th className="py-2 px-2">Accuracy</th>
                <th className="py-2 px-2">F1 Weighted</th>
                <th className="py-2 px-2">F1 Macro</th>
                <th className="py-2 px-2">TPR</th>
                <th className="py-2 px-2">FPR</th>
                <th className="py-2 pl-2">Train (s)</th>
              </tr>
            </thead>
            <tbody>
              {models.map((m, idx) => (
                <tr
                  key={m.name}
                  onClick={() => setSelectedModelIdx(idx)}
                  className={`border-b border-slate-800/60 cursor-pointer transition ${
                    idx === selectedModelIdx
                      ? 'bg-cyan-500/10 text-white'
                      : 'text-slate-300 hover:bg-slate-800/40'
                  }`}
                >
                  <td className="py-2.5 pr-3 font-semibold flex items-center gap-2">
                    {m.name === 'Stacking Ensemble' && (
                      <Layers className="h-3.5 w-3.5 text-cyan-400 shrink-0" />
                    )}
                    {m.name}
                  </td>
                  <td className="py-2.5 px-2 font-mono text-emerald-300">{(m.accuracy * 100).toFixed(2)}%</td>
                  <td className="py-2.5 px-2 font-mono">{(m.f1_weighted * 100).toFixed(2)}%</td>
                  <td className="py-2.5 px-2 font-mono">{(m.f1_macro * 100).toFixed(2)}%</td>
                  <td className="py-2.5 px-2 font-mono text-cyan-300">{(m.tpr * 100).toFixed(2)}%</td>
                  <td className="py-2.5 px-2 font-mono text-amber-300">{(m.fpr * 100).toFixed(2)}%</td>
                  <td className="py-2.5 pl-2 font-mono text-slate-400">{m.train_seconds}s</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="mt-3 text-[11px] text-slate-500">
            Click any model row to inspect its confusion matrix and per-class precision/recall below.
          </p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h3 className="text-sm font-semibold text-white mb-3 flex items-center gap-2">
            <BarChart3 className="h-4 w-4 text-cyan-400" />
            Accuracy vs Macro-F1 vs Detection Rate (TPR)
          </h3>
          <div className="h-72">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="name" stroke="#94a3b8" fontSize={11} />
                <YAxis domain={[75, 100]} stroke="#64748b" fontSize={11} />
                <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', borderRadius: 8 }} />
                <Bar dataKey="Accuracy" fill="#06b6d4" radius={[4, 4, 0, 0]} />
                <Bar dataKey="F1_Macro" fill="#10b981" radius={[4, 4, 0, 0]} />
                <Bar dataKey="TPR" fill="#a855f7" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Confusion Matrix + Per-Class + Feature Importance */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <div className="xl:col-span-2 rounded-xl border border-slate-800 bg-slate-900/70 p-5 overflow-x-auto">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold text-white">
              Confusion Matrix — <span className="text-cyan-300">{activeModel.name}</span>
            </h3>
            <span className="text-xs text-slate-400">Rows: True · Cols: Predicted</span>
          </div>

          <table className="w-full border-collapse text-[11px]">
            <thead>
              <tr>
                <th className="p-1.5 text-left text-slate-400">True \ Pred</th>
                {classes.map((c) => (
                  <th key={c} className="p-1.5 text-center text-slate-300 font-medium">
                    {c}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {activeModel.confusion_matrix.map((row, rIdx) => (
                <tr key={classes[rIdx]}>
                  <td className="p-1.5 font-semibold text-slate-300">{classes[rIdx]}</td>
                  {row.map((val, cIdx) => {
                    const intensity = Math.min(1, val / Math.max(1, maxCell * 0.65));
                    const isDiag = rIdx === cIdx;
                    const bg = isDiag
                      ? `rgba(6, 182, 212, ${0.15 + intensity * 0.65})`
                      : val > 0
                      ? `rgba(244, 63, 94, ${0.18 + Math.min(0.6, val / 40)})`
                      : 'rgba(15, 23, 42, 0.6)';
                    return (
                      <td
                        key={cIdx}
                        style={{ backgroundColor: bg }}
                        className="border border-slate-800 p-2 text-center font-mono text-white"
                      >
                        {val}
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>

          <h4 className="mt-5 mb-2 text-xs font-semibold text-slate-300">Per-Class Classification Report</h4>
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-4 lg:grid-cols-7">
            {activeModel.per_class.map((pc) => (
              <div key={pc.label} className="rounded-lg border border-slate-800 bg-slate-950/70 p-2.5 text-xs">
                <div className="font-semibold text-white truncate">{pc.label}</div>
                <div className="mt-1 text-[11px] text-slate-400">F1: <span className="text-emerald-300 font-mono">{(pc.f1_score * 100).toFixed(1)}%</span></div>
                <div className="text-[11px] text-slate-400">Rec: <span className="text-cyan-300 font-mono">{(pc.recall * 100).toFixed(1)}%</span></div>
                <div className="text-[10px] text-slate-500">n={pc.support}</div>
              </div>
            ))}
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h3 className="text-sm font-semibold text-white mb-1">Top Feature Importances</h3>
          <p className="text-xs text-slate-400 mb-4">Ensemble average across DT, RF, ET, XGBoost & LightGBM</p>
          <div className="space-y-2.5 max-h-[420px] overflow-y-auto pr-1">
            {benchmark.feature_importance.slice(0, 14).map((fi) => {
              const isSelected = benchmark.dataset.selected_features.includes(fi.feature);
              const pct = Math.min(100, fi.importance * 600);
              return (
                <div key={fi.feature} className="text-xs">
                  <div className="flex justify-between mb-1">
                    <span className="text-slate-200 truncate pr-2">
                      {fi.feature}
                      {isSelected && (
                        <span className="ml-1.5 rounded bg-cyan-500/15 px-1 text-[9px] text-cyan-300">
                          TOP 90%
                        </span>
                      )}
                    </span>
                    <span className="font-mono text-slate-400">{fi.importance.toFixed(4)}</span>
                  </div>
                  <div className="h-1.5 w-full rounded-full bg-slate-800 overflow-hidden">
                    <div className="h-full rounded-full bg-gradient-to-r from-cyan-500 to-emerald-400" style={{ width: `${pct}%` }} />
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </div>
  );
}
