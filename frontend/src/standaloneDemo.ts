import benchmarkFallback from './data/benchmarkFallback.json';
import type {
  AlertItem,
  AuditLogItem,
  AuthUser,
  BenchmarkReport,
  CaptureStatusInfo,
  DashboardOverview,
  DriftReport,
  EveEvent,
  FeedbackItem,
  SuricataRule,
  WebhookItem,
} from './types';

const BENCHMARK = benchmarkFallback as unknown as BenchmarkReport;

const INITIAL_RULES: SuricataRule[] = [
  {
    id: 1,
    sid: 1000001,
    action: 'alert',
    protocol: 'TCP',
    msg: 'SENTINEL DDoS: High-Rate TCP SYN Flood (hping3 pattern)',
    classtype: 'attempted-dos',
    raw_rule: 'alert tcp any any -> $HOME_NET 80 (msg:"SENTINEL DDoS: High-Rate TCP SYN Flood (hping3 pattern)"; flags:S,12; threshold:type both, track by_src, count 150, seconds 5; classtype:attempted-dos; sid:1000001; rev:1;)',
    enabled: true,
    hits: 19,
  },
  {
    id: 2,
    sid: 1000002,
    action: 'drop',
    protocol: 'TCP',
    msg: 'SENTINEL IPS: TCP XMAS Tree Flood Detected (RSAFPUXY)',
    classtype: 'attempted-dos',
    raw_rule: 'drop tcp any any -> $HOME_NET any (msg:"SENTINEL IPS: TCP XMAS Tree Flood Detected (RSAFPUXY)"; flags:FPU,12; classtype:attempted-dos; sid:1000002; rev:1;)',
    enabled: true,
    hits: 14,
  },
  {
    id: 3,
    sid: 1000003,
    action: 'alert',
    protocol: 'TCP',
    msg: 'SENTINEL RECON: Rapid TCP SYN Port Scan Sweep',
    classtype: 'attempted-recon',
    raw_rule: 'alert tcp any any -> $HOME_NET any (msg:"SENTINEL RECON: Rapid TCP SYN Port Scan Sweep"; flags:S,12; threshold:type threshold, track by_src, count 20, seconds 3; classtype:attempted-recon; sid:1000003; rev:1;)',
    enabled: true,
    hits: 23,
  },
  {
    id: 4,
    sid: 1000004,
    action: 'alert',
    protocol: 'TCP',
    msg: 'SENTINEL BRUTEFORCE: SSH Authentication Flood',
    classtype: 'attempted-admin',
    raw_rule: 'alert tcp any any -> $HOME_NET 22 (msg:"SENTINEL BRUTEFORCE: SSH Authentication Flood"; flags:PA,12; classtype:attempted-admin; sid:1000004; rev:1;)',
    enabled: true,
    hits: 11,
  },
  {
    id: 5,
    sid: 1000005,
    action: 'alert',
    protocol: 'HTTP',
    msg: 'SENTINEL WEB: Potential SQL Injection Attempt',
    classtype: 'web-application-attack',
    raw_rule: 'alert http any any -> $HOME_NET any (msg:"SENTINEL WEB: Potential SQL Injection Attempt"; content:"UNION SELECT"; nocase; classtype:web-application-attack; sid:1000005; rev:1;)',
    enabled: true,
    hits: 8,
  },
  {
    id: 6,
    sid: 1000007,
    action: 'alert',
    protocol: 'DNS',
    msg: 'SENTINEL BOTNET: Suspicious Periodic C2 Beaconing',
    classtype: 'trojan-activity',
    raw_rule: 'alert dns any any -> any any (msg:"SENTINEL BOTNET: Suspicious Periodic C2 Beaconing"; classtype:trojan-activity; sid:1000007; rev:1;)',
    enabled: true,
    hits: 6,
  },
  {
    id: 7,
    sid: 1000008,
    action: 'alert',
    protocol: 'IP',
    msg: 'SENTINEL EXFIL: Anomalous Outbound Data Spike',
    classtype: 'policy-violation',
    raw_rule: 'alert ip $HOME_NET any -> $EXTERNAL_NET any (msg:"SENTINEL EXFIL: Anomalous Outbound Data Spike"; classtype:policy-violation; sid:1000008; rev:1;)',
    enabled: true,
    hits: 4,
  },
];

const state: {
  user: AuthUser | null;
  ipsAutoBlock: boolean;
  packetsInspected: number;
  packetsDropped: number;
  alerts: AlertItem[];
  blockedIps: DashboardOverview['blocked_ips'];
  rules: SuricataRule[];
  eve: EveEvent[];
  webhooks: WebhookItem[];
  auditLogs: AuditLogItem[];
  feedback: FeedbackItem[];
  nextId: number;
} = {
  user: null,
  ipsAutoBlock: true,
  packetsInspected: 14820,
  packetsDropped: 1940,
  nextId: 100,
  alerts: [
    {
      id: 1,
      timestamp: new Date(Date.now() - 45000).toISOString(),
      src_ip: '45.155.205.91',
      src_port: 54812,
      dst_ip: '172.16.24.161',
      dst_port: 80,
      protocol: 'TCP',
      attack_class: 'DoS',
      severity: 'CRITICAL',
      confidence: 0.9984,
      anomaly_score: 0.79,
      suricata_sid: 1000002,
      suricata_msg: 'SENTINEL IPS: TCP XMAS Tree Flood Detected (RSAFPUXY)',
      mitigation_action: 'DROPPED (IPS)',
      acknowledged: false,
      intel: { ip: '45.155.205.91', scope: 'EXTERNAL', country: 'NL', asn: 'AS209605', org: 'HostBrr Transit', risk: 92, tag: 'DDoS Botnet Source' },
      top_features: [
        { feature: 'SYN Flag Count', value: 12, z_deviation: 19.8, impact_score: 1.61 },
        { feature: 'Total Fwd Packets', value: 240, z_deviation: 16.4, impact_score: 1.19 },
        { feature: 'Bwd Packet Length Std', value: 540, z_deviation: 3.7, impact_score: 0.21 },
      ],
      base_votes: { 'Decision Tree': 'DoS', 'Random Forest': 'DoS', 'Extra Trees': 'DoS', XGBoost: 'DoS', LightGBM: 'DoS' },
    },
    {
      id: 2,
      timestamp: new Date(Date.now() - 95000).toISOString(),
      src_ip: '103.82.19.12',
      src_port: 49210,
      dst_ip: '172.16.24.161',
      dst_port: 22,
      protocol: 'TCP',
      attack_class: 'BruteForce',
      severity: 'HIGH',
      confidence: 0.9912,
      anomaly_score: 0.64,
      suricata_sid: 1000004,
      suricata_msg: 'SENTINEL BRUTEFORCE: SSH Authentication Flood',
      mitigation_action: 'ALERTED',
      acknowledged: false,
      intel: { ip: '103.82.19.12', scope: 'EXTERNAL', country: 'SG', asn: 'AS136787', org: 'CloudHost APAC', risk: 76, tag: 'Credential BruteForcer' },
      top_features: [
        { feature: 'Destination Port', value: 22, z_deviation: 2.9, impact_score: 0.34 },
        { feature: 'PSH Flag Count', value: 1, z_deviation: 1.2, impact_score: 0.14 },
      ],
      base_votes: { 'Decision Tree': 'BruteForce', 'Random Forest': 'BruteForce', 'Extra Trees': 'BruteForce', XGBoost: 'BruteForce', LightGBM: 'BruteForce' },
    },
    {
      id: 3,
      timestamp: new Date(Date.now() - 160000).toISOString(),
      src_ip: '91.132.147.202',
      src_port: 39411,
      dst_ip: '10.0.12.40',
      dst_port: 44122,
      protocol: 'TCP',
      attack_class: 'PortScan',
      severity: 'MEDIUM',
      confidence: 0.9965,
      anomaly_score: 0.58,
      suricata_sid: 1000003,
      suricata_msg: 'SENTINEL RECON: Rapid TCP SYN Port Scan Sweep',
      mitigation_action: 'ALERTED',
      acknowledged: true,
      intel: { ip: '91.132.147.202', scope: 'EXTERNAL', country: 'FR', asn: 'AS49981', org: 'WorldStream Scanner', risk: 79, tag: 'Automated Recon Scanner' },
      top_features: [
        { feature: 'Flow Duration', value: 1800, z_deviation: 4.4, impact_score: 0.42 },
        { feature: 'RST Flag Count', value: 1, z_deviation: 3.1, impact_score: 0.28 },
      ],
      base_votes: { 'Decision Tree': 'PortScan', 'Random Forest': 'PortScan', 'Extra Trees': 'PortScan', XGBoost: 'PortScan', LightGBM: 'PortScan' },
    },
  ],
  blockedIps: [
    {
      id: 1,
      ip_address: '45.155.205.91',
      reason: 'SENTINEL IPS: TCP XMAS Tree Flood Detected (RSAFPUXY)',
      attack_class: 'DoS',
      blocked_at: new Date(Date.now() - 45000).toISOString(),
      auto_blocked: true,
      intel: { ip: '45.155.205.91', scope: 'EXTERNAL', country: 'NL', asn: 'AS209605', org: 'HostBrr Transit', risk: 92, tag: 'DDoS Botnet Source' },
    },
  ],
  rules: INITIAL_RULES,
  eve: [
    {
      line: 1,
      timestamp: new Date(Date.now() - 45000).toISOString(),
      event_type: 'alert',
      src_ip: '45.155.205.91',
      src_port: 54812,
      dst_ip: '172.16.24.161',
      dst_port: 80,
      protocol: 'TCP',
      signature: 'SENTINEL IPS: TCP XMAS Tree Flood Detected (RSAFPUXY)',
      signature_id: 1000002,
      category: 'attempted-dos',
      action: 'blocked',
      severity: 'CRITICAL',
    },
  ],
  webhooks: [],
  auditLogs: [
    {
      id: 1,
      timestamp: new Date(Date.now() - 45000).toISOString(),
      actor: 'system',
      role: 'engine',
      action: 'IPS_QUARANTINE',
      target: '45.155.205.91',
      details: 'Auto-blocked by Suricata SID 1000002 + Stacking Ensemble',
    },
  ],
  feedback: [],
};

const SCENARIOS = [
  { key: 'SYN_FLOOD', label: 'DoS TCP SYN Flood (hping3)', attack_hint: 'DoS', protocol: 'TCP', command: 'sudo hping3 -S -p 80 --flood --rand-source 172.16.24.161' },
  { key: 'XMAS_FLOOD', label: 'DDoS XMAS Tree Flood (hping3)', attack_hint: 'DoS', protocol: 'TCP', command: 'sudo hping3 172.16.24.161 --flood --destport 80 --syn --ack --fin --rst --push --urg --xmas' },
  { key: 'PORTSCAN', label: 'Stealth SYN PortScan Sweep', attack_hint: 'PortScan', protocol: 'TCP', command: 'nmap -sS -T4 -p 1-65535 172.16.24.161' },
  { key: 'BRUTEFORCE', label: 'SSH Credential BruteForce', attack_hint: 'BruteForce', protocol: 'TCP', command: 'hydra -l admin -P rockyou.txt ssh://172.16.24.161' },
  { key: 'WEB_ATTACK', label: 'Web SQLi / XSS Payload Probe', attack_hint: 'WebAttack', protocol: 'TCP', command: "sqlmap -u 'http://172.16.24.161/search?q=1' --batch" },
  { key: 'BOTNET', label: 'Botnet C2 Periodic Beacon', attack_hint: 'Bot', protocol: 'TCP', command: 'beacon -> c2-node-8821x99a.xyz:8080' },
  { key: 'ZERO_DAY', label: 'Zero-Day Encrypted Tunnel Anomaly', attack_hint: 'Infiltration', protocol: 'TCP', command: 'exfil-tunnel --covert-tls --dst 198.51.100.77:4444' },
];

function nowTimeStr(offsetSec = 0) {
  return new Date(Date.now() - offsetSec * 1000).toISOString().slice(11, 19);
}

const timelinePoints = Array.from({ length: 12 }, (_, i) => ({
  time: nowTimeStr((12 - i) * 10),
  benign_flows: 8 + ((i * 3) % 7),
  attack_flows: (i % 3) + 1,
  packets_inspected: 12000 + i * 240,
  packets_dropped: 1600 + i * 28,
}));

function classifyFeaturesLocal(features: Record<string, number>) {
  const syn = Number(features['SYN Flag Count'] ?? 0);
  const urg = Number(features['URG Flag Count'] ?? 0);
  const rst = Number(features['RST Flag Count'] ?? 0);
  const fwdPkts = Number(features['Total Fwd Packets'] ?? 0);
  const dur = Number(features['Flow Duration'] ?? 0);
  const port = Number(features['Destination Port'] ?? 80);

  if (syn >= 3 && fwdPkts >= 40) {
    const isXmas = urg >= 1;
    return {
      attack_class: 'DoS',
      confidence: 0.996,
      anomaly_score: 0.78,
      is_zero_day_anomaly: false,
      suricata_match: {
        sid: isXmas ? 1000002 : 1000001,
        action: isXmas ? 'drop' : 'alert',
        msg: isXmas ? 'SENTINEL IPS: TCP XMAS Tree Flood Detected (RSAFPUXY)' : 'SENTINEL DDoS: High-Rate TCP SYN Flood',
        classtype: 'attempted-dos',
      },
    };
  }
  if (syn >= 1 && rst >= 1 && dur < 15000) {
    return {
      attack_class: 'PortScan',
      confidence: 0.994,
      anomaly_score: 0.56,
      is_zero_day_anomaly: false,
      suricata_match: {
        sid: 1000003,
        action: 'alert',
        msg: 'SENTINEL RECON: Rapid TCP SYN Port Scan Sweep',
        classtype: 'attempted-recon',
      },
    };
  }
  if (port === 22 || port === 21 || port === 3389) {
    return {
      attack_class: 'BruteForce',
      confidence: 0.985,
      anomaly_score: 0.61,
      is_zero_day_anomaly: false,
      suricata_match: {
        sid: 1000004,
        action: 'alert',
        msg: 'SENTINEL BRUTEFORCE: SSH Authentication Flood',
        classtype: 'attempted-admin',
      },
    };
  }
  return {
    attack_class: 'BENIGN',
    confidence: 0.992,
    anomaly_score: 0.14,
    is_zero_day_anomaly: false,
    suricata_match: null,
  };
}

export const standaloneDemo = {
  getOverview(): DashboardOverview {
    const classCounts: Record<string, number> = {};
    const burstMap = new Map<string, { src_ip: string; attack_class: string; severity: string; count: number; last_seen: string; intel: NonNullable<AlertItem['intel']> }>();
    for (const a of state.alerts) {
      classCounts[a.attack_class] = (classCounts[a.attack_class] ?? 0) + 1;
      const k = `${a.src_ip}::${a.attack_class}`;
      const existing = burstMap.get(k);
      if (existing) existing.count += 1;
      else if (a.intel) {
        burstMap.set(k, {
          src_ip: a.src_ip,
          attack_class: a.attack_class,
          severity: a.severity,
          count: 1,
          last_seen: a.timestamp,
          intel: a.intel,
        });
      }
    }
    return {
      kpis: {
        total_alerts: state.alerts.length,
        critical_alerts: state.alerts.filter((a) => a.severity === 'CRITICAL').length,
        blocked_ips: state.blockedIps.length,
        packets_inspected: state.packetsInspected,
        packets_dropped: state.packetsDropped,
        ips_auto_block: state.ipsAutoBlock,
        stacking_accuracy: 0.99531,
        stacking_tpr: 0.99167,
        stacking_fpr: 0.0,
      },
      timeline: timelinePoints,
      attack_breakdown: Object.entries(classCounts).map(([name, value]) => ({ name, value })),
      burst_groups: Array.from(burstMap.values()),
      recent_alerts: state.alerts.slice(0, 40),
      blocked_ips: state.blockedIps,
      scenarios: SCENARIOS,
    };
  },

  getBenchmarks(): BenchmarkReport {
    return BENCHMARK;
  },

  login(username: string): { access_token: string; token_type: string; user: AuthUser } {
    const role = username.toLowerCase() === 'admin' ? 'admin' : 'analyst';
    state.user = {
      username,
      role,
      full_name: role === 'admin' ? 'Lead SOC Administrator (Cloud Demo)' : 'Tier-2 Analyst (Cloud Demo)',
    };
    return { access_token: 'cloud-demo-token', token_type: 'bearer', user: state.user };
  },

  getMe() {
    return { authenticated: state.user !== null, user: state.user };
  },

  toggleIPS(autoBlock: boolean) {
    state.ipsAutoBlock = autoBlock;
    return { ips_auto_block: state.ipsAutoBlock };
  },

  simulateAttack(scenario: string, count: number) {
    const map: Record<string, { cls: string; sev: AlertItem['severity']; sid: number | null; msg: string | null; ip: string; port: number }> = {
      SYN_FLOOD: { cls: 'DoS', sev: 'CRITICAL', sid: 1000001, msg: 'SENTINEL DDoS: High-Rate TCP SYN Flood', ip: '185.220.101.34', port: 80 },
      XMAS_FLOOD: { cls: 'DoS', sev: 'CRITICAL', sid: 1000002, msg: 'SENTINEL IPS: TCP XMAS Tree Flood Detected', ip: '45.155.205.91', port: 80 },
      PORTSCAN: { cls: 'PortScan', sev: 'MEDIUM', sid: 1000003, msg: 'SENTINEL RECON: Rapid TCP SYN Port Scan Sweep', ip: '91.132.147.202', port: 44122 },
      BRUTEFORCE: { cls: 'BruteForce', sev: 'HIGH', sid: 1000004, msg: 'SENTINEL BRUTEFORCE: SSH Authentication Flood', ip: '103.82.19.12', port: 22 },
      WEB_ATTACK: { cls: 'WebAttack', sev: 'HIGH', sid: 1000005, msg: 'SENTINEL WEB: Potential SQL Injection Attempt', ip: '185.220.101.34', port: 443 },
      BOTNET: { cls: 'Bot', sev: 'HIGH', sid: 1000007, msg: 'SENTINEL BOTNET: Suspicious Periodic C2 Beaconing', ip: '91.132.147.202', port: 8080 },
      ZERO_DAY: { cls: 'Zero-Day Anomaly', sev: 'CRITICAL', sid: 1000008, msg: 'SENTINEL EXFIL: Anomalous Outbound Data Spike', ip: '198.51.100.77', port: 4444 },
    };
    const meta = map[scenario] ?? map.SYN_FLOOD;
    const events: AlertItem[] = [];
    for (let i = 0; i < count; i++) {
      const id = ++state.nextId;
      const dropped = state.ipsAutoBlock && meta.sev === 'CRITICAL';
      const item: AlertItem = {
        id,
        timestamp: new Date().toISOString(),
        src_ip: meta.ip,
        src_port: 40000 + ((id * 73) % 20000),
        dst_ip: '172.16.24.161',
        dst_port: meta.port,
        protocol: 'TCP',
        attack_class: meta.cls,
        severity: meta.sev,
        confidence: 0.991,
        anomaly_score: meta.sev === 'CRITICAL' ? 0.81 : 0.62,
        suricata_sid: meta.sid,
        suricata_msg: meta.msg,
        mitigation_action: dropped ? 'DROPPED (IPS)' : 'ALERTED',
        acknowledged: false,
        intel: { ip: meta.ip, scope: 'EXTERNAL', country: 'DE', asn: 'AS205100', org: 'External Threat Source', risk: 86, tag: meta.cls },
      };
      state.alerts.unshift(item);
      events.push(item);
      state.packetsInspected += 120;
      if (dropped) {
        state.packetsDropped += 95;
        if (!state.blockedIps.some((b) => b.ip_address === meta.ip)) {
          state.blockedIps.unshift({
            id,
            ip_address: meta.ip,
            reason: meta.msg || `ML Stacking detected ${meta.cls}`,
            attack_class: meta.cls,
            blocked_at: item.timestamp,
            auto_blocked: true,
            intel: item.intel,
          });
        }
      }
    }
    timelinePoints.push({
      time: nowTimeStr(),
      benign_flows: 9,
      attack_flows: count,
      packets_inspected: state.packetsInspected,
      packets_dropped: state.packetsDropped,
    });
    if (timelinePoints.length > 24) timelinePoints.shift();
    return { scenario, count, events };
  },

  acknowledgeAlert(id: number) {
    const a = state.alerts.find((x) => x.id === id);
    if (a) a.acknowledged = true;
    return { id, acknowledged: true };
  },

  submitFeedback(id: number, verdict: 'CONFIRMED' | 'FALSE_POSITIVE', correctedClass: string, notes: string) {
    const a = state.alerts.find((x) => x.id === id);
    if (a) {
      a.acknowledged = true;
      a.feedback_verdict = verdict;
    }
    const item: FeedbackItem = {
      id: ++state.nextId,
      alert_id: id,
      verdict,
      corrected_class: correctedClass,
      notes,
      reviewer: state.user?.username ?? 'demo-analyst',
      created_at: new Date().toISOString(),
    };
    state.feedback.unshift(item);
    return { id: item.id, alert_id: id, verdict };
  },

  listFeedback: () => ({ items: state.feedback }),

  unblockIP(ip: string) {
    state.blockedIps = state.blockedIps.filter((b) => b.ip_address !== ip);
    return { status: 'unblocked' };
  },

  getDrift(): DriftReport {
    return {
      sample_count: 180,
      overall_drift_score: 0.42,
      status: 'Nominal',
      features: [
        { feature: 'SYN Flag Count', baseline_mean: 0.65, live_mean: 0.72, z_shift: 0.14, status: 'STABLE' },
        { feature: 'Flow Duration', baseline_mean: 396000, live_mean: 412000, z_shift: 0.08, status: 'STABLE' },
        { feature: 'Total Fwd Packets', baseline_mean: 21.4, live_mean: 26.1, z_shift: 0.31, status: 'STABLE' },
      ],
    };
  },

  predictFlow(features: Record<string, number>) {
    const base = classifyFeaturesLocal(features);
    return {
      ...base,
      probabilities: { [base.attack_class]: base.confidence, BENIGN: +(1 - base.confidence).toFixed(4) },
      top_contributing_features: [
        { feature: 'SYN Flag Count', value: features['SYN Flag Count'] ?? 0, z_deviation: 12.4, impact_score: 1.42 },
        { feature: 'Total Fwd Packets', value: features['Total Fwd Packets'] ?? 0, z_deviation: 9.8, impact_score: 0.94 },
        { feature: 'Destination Port', value: features['Destination Port'] ?? 80, z_deviation: 1.6, impact_score: 0.21 },
      ],
      base_model_votes: {
        'Decision Tree': base.attack_class,
        'Random Forest': base.attack_class,
        'Extra Trees': base.attack_class,
        XGBoost: base.attack_class,
        LightGBM: base.attack_class,
      },
    };
  },

  async analyzeCsv(file: File) {
    const text = await file.text();
    const lines = text.split(/\r?\n/).filter(Boolean);
    const rows = Math.max(1, lines.length - 1);
    return {
      filename: file.name,
      rows_analyzed: rows,
      class_summary: { BENIGN: Math.max(1, Math.floor(rows * 0.6)), DoS: Math.floor(rows * 0.25), PortScan: Math.max(0, rows - Math.floor(rows * 0.6) - Math.floor(rows * 0.25)) },
      zero_day_anomalies: Math.floor(rows * 0.03),
      ground_truth_accuracy: null,
      sample_predictions: Array.from({ length: Math.min(20, rows) }, (_, i) => ({
        row_index: i,
        predicted_class: i % 4 === 0 ? 'DoS' : 'BENIGN',
        confidence: 0.991,
        anomaly_score: i % 4 === 0 ? 0.76 : 0.14,
        is_zero_day_anomaly: false,
      })),
    };
  },

  getSuricataRules: () => ({ rules: state.rules }),
  toggleSuricataRule(sid: number) {
    const r = state.rules.find((x) => x.sid === sid);
    if (r) r.enabled = !r.enabled;
    return { sid, enabled: r?.enabled ?? true };
  },
  createSuricataRule(rawRule: string) {
    const sidMatch = rawRule.match(/sid:(\d+)/);
    const msgMatch = rawRule.match(/msg:"([^"]+)"/);
    const sid = sidMatch ? Number(sidMatch[1]) : 1000099;
    const msg = msgMatch ? msgMatch[1] : 'Custom Rule';
    state.rules.push({
      id: ++state.nextId,
      sid,
      action: rawRule.trim().toLowerCase().startsWith('drop') ? 'drop' : 'alert',
      protocol: 'TCP',
      msg,
      classtype: 'custom',
      raw_rule: rawRule,
      enabled: true,
      hits: 0,
    });
    return { sid, msg };
  },
  getEveEvents: () => ({ events: state.eve }),
  getCaptureStatus: (): CaptureStatusInfo => ({
    platform: 'Vercel Edge / Cloud Demo',
    preferred_interface: 'cloud-sandbox',
    interfaces: ['cloud-sandbox'],
    raw_socket_capable: false,
    scapy_available: false,
    detail: 'Cloud Demo Mode active (connect VITE_API_BASE_URL to a hosted FastAPI backend for live server telemetry)',
  }),
  getAuditLogs: () => ({ logs: state.auditLogs }),
  listWebhooks: () => ({ webhooks: state.webhooks }),
  createWebhook(payload: { name: string; provider: string; url: string; min_severity: string }) {
    const item: WebhookItem = {
      id: ++state.nextId,
      name: payload.name,
      provider: payload.provider as WebhookItem['provider'],
      url: payload.url,
      min_severity: payload.min_severity as WebhookItem['min_severity'],
      enabled: true,
    };
    state.webhooks.push(item);
    return { id: item.id, name: item.name };
  },
  deleteWebhook(id: number) {
    state.webhooks = state.webhooks.filter((w) => w.id !== id);
    return { deleted: id };
  },
};
