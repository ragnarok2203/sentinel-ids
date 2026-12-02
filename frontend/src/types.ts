export interface FeatureContribution {
  feature: string;
  value: number;
  z_deviation: number;
  impact_score: number;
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
  top_features?: FeatureContribution[];
  base_votes?: Record<string, string>;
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
  recent_alerts: AlertItem[];
  blocked_ips: BlockedIPItem[];
  scenarios: ScenarioItem[];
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
