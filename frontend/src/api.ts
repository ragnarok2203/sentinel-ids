import { standaloneDemo } from './standaloneDemo';
import type {
  AuditLogItem,
  AuthUser,
  BenchmarkReport,
  CaptureStatusInfo,
  DashboardOverview,
  DriftReport,
  EveEvent,
  FeedbackItem,
  SuricataRule,
  ThreatIntel,
  WebhookItem,
} from './types';

const TOKEN_STORAGE_KEY = 'sentinel_ids_token';
const API_BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined)?.replace(/\/$/, '') ?? '';

export function isCloudDemoHost(): boolean {
  if (API_BASE) return false;
  if (typeof window === 'undefined') return false;
  const h = window.location.hostname;
  return h !== 'localhost' && h !== '127.0.0.1' && h !== '::1';
}

export function getApiBaseUrl(): string {
  return API_BASE;
}

let authRequiredHandler: (() => void) | null = null;

export function setAuthRequiredHandler(fn: (() => void) | null) {
  authRequiredHandler = fn;
}

export function getStoredToken(): string | null {
  try {
    return localStorage.getItem(TOKEN_STORAGE_KEY);
  } catch {
    return null;
  }
}

export function setStoredToken(token: string | null) {
  try {
    if (token) localStorage.setItem(TOKEN_STORAGE_KEY, token);
    else localStorage.removeItem(TOKEN_STORAGE_KEY);
  } catch {
    // ignore storage quota errors
  }
}

async function request<T>(url: string, options?: RequestInit): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(options?.headers);
  if (token && !headers.has('Authorization')) {
    headers.set('Authorization', `Bearer ${token}`);
  }

  const res = await fetch(`${API_BASE}${url}`, { ...options, headers });
  if (res.status === 401 && authRequiredHandler && !url.includes('/api/auth/login')) {
    authRequiredHandler();
  }
  if (!res.ok) {
    const text = await res.text();
    let msg = text || `Request failed: ${res.status}`;
    try {
      const parsed = JSON.parse(text);
      if (parsed?.detail) msg = String(parsed.detail);
    } catch {
      // keep raw message
    }
    throw new Error(msg);
  }
  return res.json();
}

export const api = {
  login: async (username: string, password: string) =>
    isCloudDemoHost()
      ? standaloneDemo.login(username)
      : request<{ access_token: string; token_type: string; user: AuthUser }>('/api/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username, password }),
        }),
  getMe: async () =>
    isCloudDemoHost()
      ? standaloneDemo.getMe()
      : request<{ authenticated: boolean; user: AuthUser | null }>('/api/auth/me'),

  getOverview: async () =>
    isCloudDemoHost()
      ? standaloneDemo.getOverview()
      : request<DashboardOverview>('/api/dashboard/overview'),
  toggleIPS: async (autoBlock: boolean) =>
    isCloudDemoHost()
      ? standaloneDemo.toggleIPS(autoBlock)
      : request<{ ips_auto_block: boolean }>('/api/ips/toggle', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ auto_block: autoBlock }),
        }),
  simulateAttack: async (scenario: string, count = 5) =>
    isCloudDemoHost()
      ? standaloneDemo.simulateAttack(scenario, count)
      : request<{ scenario: string; count: number; events: unknown[] }>('/api/simulate/attack', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ scenario, count }),
        }),
  acknowledgeAlert: async (id: number) =>
    isCloudDemoHost()
      ? standaloneDemo.acknowledgeAlert(id)
      : request<{ id: number; acknowledged: boolean }>(`/api/alerts/${id}/acknowledge`, {
          method: 'POST',
        }),
  submitFeedback: async (id: number, verdict: 'CONFIRMED' | 'FALSE_POSITIVE', correctedClass: string, notes = '') =>
    isCloudDemoHost()
      ? standaloneDemo.submitFeedback(id, verdict, correctedClass, notes)
      : request<{ id: number; alert_id: number; verdict: string }>(`/api/alerts/${id}/feedback`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ verdict, corrected_class: correctedClass, notes }),
        }),
  listFeedback: async () =>
    isCloudDemoHost()
      ? standaloneDemo.listFeedback()
      : request<{ items: FeedbackItem[] }>('/api/alerts/feedback'),
  unblockIP: async (ip: string) =>
    isCloudDemoHost()
      ? standaloneDemo.unblockIP(ip)
      : request<{ status: string }>(`/api/blocklist/${encodeURIComponent(ip)}`, {
          method: 'DELETE',
        }),

  getBenchmarks: async () =>
    isCloudDemoHost()
      ? standaloneDemo.getBenchmarks()
      : request<BenchmarkReport>('/api/models/benchmarks'),
  getDrift: async () =>
    isCloudDemoHost()
      ? standaloneDemo.getDrift()
      : request<DriftReport>('/api/models/drift'),
  retrainModels: async (scale = 1.0) =>
    isCloudDemoHost()
      ? standaloneDemo.getBenchmarks()
      : request<BenchmarkReport>(`/api/models/train?scale=${scale}`, { method: 'POST' }),
  trainFromCsv: async (file: File) => {
    if (isCloudDemoHost()) return standaloneDemo.getBenchmarks();
    const fd = new FormData();
    fd.append('file', file);
    return request<BenchmarkReport>('/api/models/train-csv', { method: 'POST', body: fd });
  },

  getSchema: () => request<{ features: string[] }>('/api/predict/schema'),
  predictFlow: async (protocol: string, features: Record<string, number>) =>
    isCloudDemoHost()
      ? standaloneDemo.predictFlow(features)
      : request<{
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
    if (isCloudDemoHost()) return standaloneDemo.analyzeCsv(file);
    const fd = new FormData();
    fd.append('file', file);
    return request<{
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
    }>('/api/predict/csv', { method: 'POST', body: fd });
  },
  analyzePcap: async (file: File) => {
    if (isCloudDemoHost()) {
      throw new Error('Binary PCAP extraction requires the FastAPI backend (set VITE_API_BASE_URL or run locally).');
    }
    const fd = new FormData();
    fd.append('file', file);
    return request<{
      filename: string;
      flows_analyzed: number;
      class_summary: Record<string, number>;
      zero_day_anomalies: number;
      suricata_hits: number;
      sample_predictions: {
        row_index: number;
        src_ip: string;
        src_port: number;
        dst_ip: string;
        dst_port: number;
        protocol: string;
        packets: number;
        bytes: number;
        predicted_class: string;
        confidence: number;
        anomaly_score: number;
        is_zero_day_anomaly: boolean;
        suricata_sid: number | null;
        suricata_msg: string | null;
        intel: ThreatIntel;
      }[];
    }>('/api/predict/pcap', { method: 'POST', body: fd });
  },

  getSuricataRules: async () =>
    isCloudDemoHost()
      ? standaloneDemo.getSuricataRules()
      : request<{ rules: SuricataRule[] }>('/api/suricata/rules'),
  toggleSuricataRule: async (sid: number) =>
    isCloudDemoHost()
      ? standaloneDemo.toggleSuricataRule(sid)
      : request<{ sid: number; enabled: boolean }>(`/api/suricata/rules/${sid}/toggle`, {
          method: 'POST',
        }),
  createSuricataRule: async (rawRule: string) =>
    isCloudDemoHost()
      ? standaloneDemo.createSuricataRule(rawRule)
      : request<{ sid: number; msg: string }>('/api/suricata/rules', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ raw_rule: rawRule }),
        }),
  getEveEvents: async () =>
    isCloudDemoHost()
      ? standaloneDemo.getEveEvents()
      : request<{ events: EveEvent[] }>('/api/suricata/eve'),
  ingestEve: (ndjson: string) =>
    request<{ parsed_count: number; events: EveEvent[] }>('/api/suricata/eve-ingest', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ndjson }),
    }),

  getCaptureStatus: async () =>
    isCloudDemoHost()
      ? standaloneDemo.getCaptureStatus()
      : request<CaptureStatusInfo>('/api/capture/status'),
  getAuditLogs: async () =>
    isCloudDemoHost()
      ? standaloneDemo.getAuditLogs()
      : request<{ logs: AuditLogItem[] }>('/api/audit-logs'),
  listWebhooks: async () =>
    isCloudDemoHost()
      ? standaloneDemo.listWebhooks()
      : request<{ webhooks: WebhookItem[] }>('/api/webhooks'),
  createWebhook: async (payload: { name: string; provider: string; url: string; min_severity: string }) =>
    isCloudDemoHost()
      ? standaloneDemo.createWebhook(payload)
      : request<{ id: number; name: string }>('/api/webhooks', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        }),
  deleteWebhook: async (id: number) =>
    isCloudDemoHost()
      ? standaloneDemo.deleteWebhook(id)
      : request<{ deleted: number }>(`/api/webhooks/${id}`, { method: 'DELETE' }),
  testWebhook: (id: number) =>
    request<{ status_code: number; ok: boolean }>(`/api/webhooks/${id}/test`, { method: 'POST' }),
};
