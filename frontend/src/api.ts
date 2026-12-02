import type { BenchmarkReport, DashboardOverview, EveEvent, SuricataRule } from './types';

async function request<T>(url: string, options?: RequestInit): Promise<T> {
  const res = await fetch(url, options);
  if (!res.ok) {
    const text = await res.text();
    throw new Error(text || `Request failed: ${res.status}`);
  }
  return res.json();
}

export const api = {
  getOverview: () => request<DashboardOverview>('/api/dashboard/overview'),
  toggleIPS: (autoBlock: boolean) =>
    request<{ ips_auto_block: boolean }>('/api/ips/toggle', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ auto_block: autoBlock }),
    }),
  simulateAttack: (scenario: string, count = 5) =>
    request<{ scenario: string; count: number; events: unknown[] }>('/api/simulate/attack', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scenario, count }),
    }),
  acknowledgeAlert: (id: number) =>
    request<{ id: number; acknowledged: boolean }>(`/api/alerts/${id}/acknowledge`, {
      method: 'POST',
    }),
  unblockIP: (ip: string) =>
    request<{ status: string }>(`/api/blocklist/${encodeURIComponent(ip)}`, {
      method: 'DELETE',
    }),
  getBenchmarks: () => request<BenchmarkReport>('/api/models/benchmarks'),
  retrainModels: (scale = 1.0) =>
    request<BenchmarkReport>(`/api/models/train?scale=${scale}`, { method: 'POST' }),
  getSchema: () => request<{ features: string[] }>('/api/predict/schema'),
  predictFlow: (protocol: string, features: Record<string, number>) =>
    request<{
      attack_class: string;
      confidence: number;
      anomaly_score: number;
      is_zero_day_anomaly: boolean;
      probabilities: Record<string, number>;
      top_contributing_features: {
        feature: string;
        value: number;
        z_deviation: number;
        impact_score: number;
      }[];
      base_model_votes: Record<string, string>;
      suricata_match: { sid: number; action: string; msg: string; classtype: string } | null;
    }>('/api/predict/flow', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ protocol, features }),
    }),
  analyzeCsv: async (file: File) => {
    const fd = new FormData();
    fd.append('file', file);
    const res = await fetch('/api/predict/csv', { method: 'POST', body: fd });
    if (!res.ok) throw new Error(await res.text());
    return res.json() as Promise<{
      filename: string;
      rows_analyzed: number;
      class_summary: Record<string, number>;
      zero_day_anomalies: number;
      ground_truth_accuracy: number | null;
      sample_predictions: {
        row_index: number;
        predicted_class: string;
        confidence: number;
        anomaly_score: number;
        is_zero_day_anomaly: boolean;
      }[];
    }>;
  },
  getSuricataRules: () => request<{ rules: SuricataRule[] }>('/api/suricata/rules'),
  toggleSuricataRule: (sid: number) =>
    request<{ sid: number; enabled: boolean }>(`/api/suricata/rules/${sid}/toggle`, {
      method: 'POST',
    }),
  createSuricataRule: (rawRule: string) =>
    request<{ sid: number; msg: string }>('/api/suricata/rules', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ raw_rule: rawRule }),
    }),
  getEveEvents: () => request<{ events: EveEvent[] }>('/api/suricata/eve'),
  ingestEve: (ndjson: string) =>
    request<{ parsed_count: number; events: EveEvent[] }>('/api/suricata/eve-ingest', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ndjson }),
    }),
};
