export type ThemeId = 'sage' | 'linen' | 'coastal' | 'charcoal' | 'obsidian';

export interface ThemeMeta {
  id: ThemeId;
  label: string;
  swatch: string;
  isDark: boolean;
  accentHex: string;
}

export const THEMES: ThemeMeta[] = [
  { id: 'sage', label: 'Natural Sage', swatch: '#1b6b56', isDark: false, accentHex: '#1b6b56' },
  { id: 'linen', label: 'Warm Linen', swatch: '#9a4e26', isDark: false, accentHex: '#9a4e26' },
  { id: 'coastal', label: 'Coastal Slate', swatch: '#1d5b79', isDark: false, accentHex: '#1d5b79' },
  { id: 'charcoal', label: 'Forest Charcoal', swatch: '#34a083', isDark: true, accentHex: '#34a083' },
  { id: 'obsidian', label: 'Warm Obsidian', swatch: '#d97706', isDark: true, accentHex: '#d97706' },
];

export interface FeatureContribution {
  feature: string;
  value: number;
  z_deviation: number;
  impact_score: number;
}

export interface ThreatIntel {
  ip: string;
  scope: string;
  country: string;
  asn: string;
  org: string;
  risk: number;
  tag: string;
}

export interface AlertItem {
  id?: number;
  timestamp: string;
  src_ip: string;
  src_port: number;
  dst_ip: string;
  dst_port: number;
  protocol: string;
  attack_class: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  confidence: number;
  anomaly_score: number;
  suricata_sid: number | null;
  suricata_msg: string | null;
  mitigation_action: string;
  acknowledged?: boolean;
  feedback_verdict?: string | null;
  intel?: ThreatIntel;
  top_features?: FeatureContribution[];
  base_votes?: Record<string, string>;
}

export interface BurstGroup {
  src_ip: string;
  attack_class: string;
  severity: string;
  count: number;
  last_seen: string;
  intel: ThreatIntel;
}

export interface TimelinePoint {
  time: string;
  benign_flows: number;
  attack_flows: number;
  packets_inspected: number;
  packets_dropped: number;
}

export interface BlockedIPItem {
  id: number;
  ip_address: string;
  reason: string;
  attack_class: string;
  blocked_at: string;
  auto_blocked: boolean;
  intel?: ThreatIntel;
}

export interface ScenarioItem {
  key: string;
  label: string;
  attack_hint?: string;
  protocol: string;
  command: string;
}

export interface DashboardOverview {
  kpis: {
    total_alerts: number;
    critical_alerts: number;
    blocked_ips: number;
    packets_inspected: number;
    packets_dropped: number;
    ips_auto_block: boolean;
    stacking_accuracy: number;
    stacking_tpr: number;
    stacking_fpr: number;
  };
  timeline: TimelinePoint[];
  attack_breakdown: { name: string; value: number }[];
  burst_groups?: BurstGroup[];
  recent_alerts: AlertItem[];
  blocked_ips: BlockedIPItem[];
  scenarios: ScenarioItem[];
}

export interface RocPoint {
  fpr: number;
  tpr: number;
}

export interface ModelMetric {
  name: string;
  accuracy: number;
  precision: number;
  recall: number;
  f1_weighted: number;
  f1_macro: number;
  tpr: number;
  fpr: number;
  roc_auc?: number;
  pr_auc?: number;
  roc_curve?: RocPoint[];
  train_seconds: number;
  inference_ms_total: number;
  confusion_matrix: number[][];
  per_class: {
    label: string;
    precision: number;
    recall: number;
    f1_score: number;
    support: number;
  }[];
}

export interface BenchmarkReport {
  dataset: {
    name: string;
    total_samples: number;
    train_samples: number;
    test_samples: number;
    total_features: number;
    selected_features_count: number;
    selected_features: string[];
    classes: string[];
    class_distribution: Record<string, number>;
  };
  full_feature_models: ModelMetric[];
  selected_feature_models: ModelMetric[];
  feature_importance: { feature: string; importance: number }[];
  trained_at: string;
}

export interface DriftReport {
  sample_count: number;
  overall_drift_score: number;
  status: string;
  features: {
    feature: string;
    baseline_mean: number;
    live_mean: number;
    z_shift: number;
    status: string;
  }[];
}

export interface SuricataRule {
  id: number;
  sid: number;
  action: string;
  protocol: string;
  msg: string;
  classtype: string;
  raw_rule: string;
  enabled: boolean;
  hits: number;
}

export interface EveEvent {
  line: number;
  timestamp: string;
  event_type: string;
  src_ip: string;
  src_port: number;
  dst_ip: string;
  dst_port: number;
  protocol: string;
  signature: string | null;
  signature_id: number | null;
  category: string;
  action: string;
  severity: string;
}

export interface AuthUser {
  username: string;
  role: 'admin' | 'analyst' | string;
  full_name: string;
}

export interface WebhookItem {
  id: number;
  name: string;
  provider: 'slack' | 'discord' | 'generic';
  url: string;
  min_severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  enabled: boolean;
}

export interface AuditLogItem {
  id: number;
  timestamp: string;
  actor: string;
  role: string;
  action: string;
  target: string;
  details: string;
}

export interface FeedbackItem {
  id: number;
  alert_id: number;
  verdict: string;
  corrected_class: string;
  notes: string;
  reviewer: string;
  created_at: string;
}

export interface CaptureStatusInfo {
  platform: string;
  preferred_interface: string;
  interfaces: string[];
  raw_socket_capable: boolean;
  scapy_available: boolean;
  detail: string;
}
