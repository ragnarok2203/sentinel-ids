"""Real-time hybrid telemetry generator, WebSocket broadcaster, and attack simulation engine."""

from __future__ import annotations

import asyncio
import json
import random
import threading
from collections import deque
from datetime import datetime, timezone
from typing import Any

from fastapi import WebSocket

from app.core.config import settings
from app.core.database import AlertEvent, BlockedIP, SessionLocal, SuricataRuleRecord
from app.ml.pipeline import inference_engine
from app.services.threat_intel import enrich_ip
from app.services.webhooks import dispatch_soar_webhooks
from app.suricata.engine import append_eve_record, evaluate_flow_against_rules, parse_eve_json_lines


ATTACK_SCENARIOS: dict[str, dict[str, Any]] = {
    "BENIGN": {
        "label": "Normal Enterprise Traffic",
        "protocol": "TCP",
        "command": "curl -s https://api.internal.local/health",
    },
    "SYN_FLOOD": {
        "label": "DoS TCP SYN Flood (hping3)",
        "attack_hint": "DoS",
        "protocol": "TCP",
        "command": "sudo hping3 -S -p 80 --flood --rand-source 172.16.24.161",
    },
    "XMAS_FLOOD": {
        "label": "DDoS XMAS Tree Flood (hping3)",
        "attack_hint": "DoS",
        "protocol": "TCP",
        "command": "sudo hping3 172.16.24.161 --flood --rand-source --destport 80 -c 25000 --syn --ack --fin --rst --push --urg --xmas --ymas",
    },
    "PORTSCAN": {
        "label": "Stealth SYN PortScan Sweep",
        "attack_hint": "PortScan",
        "protocol": "TCP",
        "command": "nmap -sS -T4 -p 1-65535 172.16.24.161",
    },
    "BRUTEFORCE": {
        "label": "SSH Credential BruteForce",
        "attack_hint": "BruteForce",
        "protocol": "TCP",
        "command": "hydra -l admin -P rockyou.txt ssh://172.16.24.161",
    },
    "WEB_ATTACK": {
        "label": "Web SQLi / XSS Payload Probe",
        "attack_hint": "WebAttack",
        "protocol": "TCP",
        "command": "sqlmap -u 'http://172.16.24.161/search?q=1' --batch",
    },
    "BOTNET": {
        "label": "Botnet C2 Periodic Beacon",
        "attack_hint": "Bot",
        "protocol": "TCP",
        "command": "beacon -> c2-node-8821x99a.xyz:8080",
    },
    "ZERO_DAY": {
        "label": "Zero-Day Encrypted Tunnel Anomaly",
        "attack_hint": "Infiltration",
        "protocol": "TCP",
        "command": "exfil-tunnel --covert-tls --dst 198.51.100.77:4444",
    },
}


def build_synthetic_flow(scenario: str) -> tuple[dict[str, float], str, str, int, str, int]:
    """Generate realistic CICIDS2017 flow features + network tuple for a given scenario."""
    rng = random.Random()
    internal_hosts = ["172.16.24.161", "10.0.12.40", "192.168.1.50", "172.16.24.10"]
    external_ips = ["45.155.205.91", "185.220.101.34", "103.82.19.12", "198.51.100.77", "91.132.147.202"]
    benign_ips = ["192.168.1.105", "192.168.1.118", "10.0.12.88", "172.16.24.22"]

    dst_ip = rng.choice(internal_hosts)
    src_port = rng.randint(32768, 61000)

    if scenario == "BENIGN":
        src_ip = rng.choice(benign_ips)
        dst_port = rng.choice([80, 443, 53, 8080])
        fwd_pkts = rng.randint(5, 28)
        bwd_pkts = rng.randint(4, 30)
        fwd_mean = rng.uniform(110, 260)
        bwd_mean = rng.uniform(280, 620)
        dur = rng.uniform(90_000, 520_000)
        bwd_std = rng.uniform(110, 260)
        bwd_min = rng.uniform(24, 72)
        syn, fin, rst, psh, ack, urg = 1.0, 1.0, 0.0, 1.0, 1.0, 0.0
        win_f, win_b = 29200.0, 64240.0
    elif scenario in ("SYN_FLOOD", "XMAS_FLOOD"):
        src_ip = rng.choice(external_ips)
        dst_port = 80
        fwd_pkts = rng.randint(95, 380)
        bwd_pkts = rng.randint(0, 8)
        fwd_mean = rng.uniform(44, 78)
        bwd_mean = rng.uniform(620, 1180)
        dur = rng.uniform(18_000, 95_000)
        bwd_std = rng.uniform(420, 740)
        bwd_min = rng.uniform(0, 14)
        if scenario == "XMAS_FLOOD":
            syn, fin, rst, psh, ack, urg = 12.0, 1.0, 1.0, 1.0, 1.0, 1.0
        else:
            syn, fin, rst, psh, ack, urg = 10.0, 0.0, 0.0, 0.0, 0.0, 0.0
        win_f, win_b = 512.0, 0.0
    elif scenario == "PORTSCAN":
        src_ip = rng.choice(external_ips)
        dst_port = rng.randint(21, 59000)
        fwd_pkts = rng.randint(1, 3)
        bwd_pkts = rng.randint(0, 1)
        fwd_mean = rng.uniform(40, 52)
        bwd_mean = rng.uniform(0, 44)
        dur = rng.uniform(600, 4_200)
        bwd_std = rng.uniform(0, 22)
        bwd_min = rng.uniform(16, 36)
        syn, fin, rst, psh, ack, urg = 1.0, 0.0, 1.0, 0.0, 0.0, 0.0
        win_f, win_b = 1024.0, 0.0
    elif scenario == "BRUTEFORCE":
        src_ip = rng.choice(external_ips)
        dst_port = 22
        fwd_pkts = rng.randint(18, 46)
        bwd_pkts = rng.randint(14, 38)
        fwd_mean = rng.uniform(115, 175)
        bwd_mean = rng.uniform(135, 195)
        dur = rng.uniform(220_000, 680_000)
        bwd_std = rng.uniform(65, 120)
        bwd_min = rng.uniform(24, 48)
        syn, fin, rst, psh, ack, urg = 1.0, 1.0, 0.0, 1.0, 1.0, 0.0
        win_f, win_b = 29200.0, 29200.0
    elif scenario == "WEB_ATTACK":
        src_ip = rng.choice(external_ips)
        dst_port = rng.choice([80, 443])
        fwd_pkts = rng.randint(10, 28)
        bwd_pkts = rng.randint(8, 22)
        fwd_mean = rng.uniform(310, 520)
        bwd_mean = rng.uniform(450, 790)
        dur = rng.uniform(380_000, 950_000)
        bwd_std = rng.uniform(240, 390)
        bwd_min = rng.uniform(52, 95)
        syn, fin, rst, psh, ack, urg = 1.0, 1.0, 0.0, 1.0, 1.0, 0.0
        win_f, win_b = 64240.0, 65535.0
    elif scenario == "BOTNET":
        src_ip = rng.choice(["10.0.12.99", "172.16.24.77"])
        dst_ip = rng.choice(external_ips)
        dst_port = 8080
        fwd_pkts = rng.randint(6, 14)
        bwd_pkts = rng.randint(5, 12)
        fwd_mean = rng.uniform(76, 112)
        bwd_mean = rng.uniform(96, 145)
        dur = rng.uniform(75_000, 190_000)
        bwd_std = rng.uniform(28, 62)
        bwd_min = rng.uniform(30, 54)
        syn, fin, rst, psh, ack, urg = 1.0, 1.0, 0.0, 1.0, 1.0, 0.0
        win_f, win_b = 8192.0, 8192.0
    else:  # ZERO_DAY / Infiltration
        src_ip = rng.choice(["192.168.1.211", "10.0.12.144"])
        dst_ip = rng.choice(external_ips)
        dst_port = 4444
        fwd_pkts = rng.randint(45, 130)
        bwd_pkts = rng.randint(32, 95)
        fwd_mean = rng.uniform(240, 390)
        bwd_mean = rng.uniform(180, 310)
        dur = rng.uniform(1_100_000, 2_400_000)
        bwd_std = rng.uniform(120, 210)
        bwd_min = rng.uniform(12, 34)
        syn, fin, rst, psh, ack, urg = 1.0, 0.0, 0.0, 1.0, 1.0, 1.0
        win_f, win_b = 4096.0, 4096.0

    dur_sec = max(dur / 1_000_000.0, 0.0005)
    tot_fwd = fwd_pkts * fwd_mean
    tot_bwd = bwd_pkts * bwd_mean
    tot_pkts = fwd_pkts + bwd_pkts
    tot_bytes = tot_fwd + tot_bwd

    flow = {
        "Destination Port": float(dst_port),
        "Flow Duration": float(dur),
        "Total Fwd Packets": float(fwd_pkts),
        "Total Backward Packets": float(bwd_pkts),
        "Total Length of Fwd Packets": float(tot_fwd),
        "Total Length of Bwd Packets": float(tot_bwd),
        "Fwd Packet Length Max": float(fwd_mean * 1.45),
        "Fwd Packet Length Mean": float(fwd_mean),
        "Bwd Packet Length Min": float(bwd_min),
        "Bwd Packet Length Mean": float(bwd_mean),
        "Bwd Packet Length Std": float(bwd_std),
        "Flow Bytes/s": float(tot_bytes / dur_sec),
        "Flow Packets/s": float(tot_pkts / dur_sec),
        "Flow IAT Mean": float(dur / max(tot_pkts - 1, 1)),
        "Fwd Header Length": float(fwd_pkts * 32),
        "Fwd Packets/s": float(fwd_pkts / dur_sec),
        "Bwd Packets/s": float(bwd_pkts / dur_sec),
        "Packet Length Std": float(bwd_std * 0.78 + 20.0),
        "Average Packet Size": float(tot_bytes / max(tot_pkts, 1)),
        "Avg Bwd Segment Size": float(bwd_mean),
        "FIN Flag Count": fin,
        "SYN Flag Count": syn,
        "RST Flag Count": rst,
        "PSH Flag Count": psh,
        "ACK Flag Count": ack,
        "URG Flag Count": urg,
        "Init_Win_bytes_forward": win_f,
        "Init_Win_bytes_backward": win_b,
    }
    return flow, src_ip, dst_ip, dst_port, "TCP", src_port


class LiveTelemetryManager:
    """Manages active WebSocket clients, IPS auto-mitigation, and continuous hybrid inspection."""

    def __init__(self) -> None:
        self.connections: set[WebSocket] = set()
        self.ips_auto_block: bool = True
        self.timeline: deque[dict[str, Any]] = deque(maxlen=40)
        self.packets_inspected: int = 0
        self.packets_dropped: int = 0
        self._task: asyncio.Task | None = None
        self._lock = threading.Lock()
        self._eve_offset: int = (
            settings.suricata_eve_path.stat().st_size if settings.suricata_eve_path.exists() else 0
        )

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self.connections.add(ws)

    def disconnect(self, ws: WebSocket) -> None:
        self.connections.discard(ws)

    async def broadcast(self, payload: dict[str, Any]) -> None:
        dead: list[WebSocket] = []
        msg = json.dumps(payload)
        for ws in list(self.connections):
            try:
                await ws.send_text(msg)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)

    def inspect_and_record(self, scenario: str, persist_benign: bool = False) -> dict[str, Any]:
        flow, src_ip, dst_ip, dst_port, protocol, src_port = build_synthetic_flow(scenario)
        ml_res = inference_engine.predict_flow(flow)
        with self._lock:
            self.packets_inspected += int(flow["Total Fwd Packets"] + flow["Total Backward Packets"])

            db = SessionLocal()
            try:
                rules = db.query(SuricataRuleRecord).all()
                s_match = evaluate_flow_against_rules(flow, protocol, rules)

                is_blocked = db.query(BlockedIP).filter(BlockedIP.ip_address == src_ip).first() is not None
                is_threat = ml_res.attack_class != "BENIGN" or ml_res.is_zero_day_anomaly or s_match is not None

                severity = "LOW"
                if ml_res.attack_class in ("DoS", "Infiltration") or (s_match and s_match.action == "drop"):
                    severity = "CRITICAL"
                elif ml_res.attack_class in ("WebAttack", "BruteForce", "Bot") or ml_res.is_zero_day_anomaly:
                    severity = "HIGH"
                elif ml_res.attack_class == "PortScan" or s_match is not None:
                    severity = "MEDIUM"

                mitigation = "ALLOWED"
                if is_blocked:
                    mitigation = "DROPPED (BLOCKLIST)"
                    self.packets_dropped += int(flow["Total Fwd Packets"])
                elif is_threat and self.ips_auto_block and (
                    severity == "CRITICAL" or (s_match and s_match.action == "drop")
                ):
                    mitigation = "DROPPED (IPS)"
                    self.packets_dropped += int(flow["Total Fwd Packets"])
                    if not is_blocked:
                        db.add(
                            BlockedIP(
                                ip_address=src_ip,
                                reason=s_match.msg if s_match else f"ML Stacking detected {ml_res.attack_class}",
                                attack_class=ml_res.attack_class,
                                auto_blocked=True,
                            )
                        )
                elif is_threat:
                    mitigation = "ALERTED"

                if s_match:
                    rule_row = db.query(SuricataRuleRecord).filter(SuricataRuleRecord.sid == s_match.sid).first()
                    if rule_row:
                        rule_row.hits += 1

                now = datetime.now(timezone.utc)
                event_payload = {
                    "timestamp": now.isoformat(),
                    "src_ip": src_ip,
                    "src_port": src_port,
                    "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    "protocol": protocol,
                    "attack_class": "Zero-Day Anomaly" if ml_res.is_zero_day_anomaly else ml_res.attack_class,
                    "severity": severity,
                    "confidence": ml_res.confidence,
                    "anomaly_score": ml_res.anomaly_score,
                    "suricata_sid": s_match.sid if s_match else None,
                    "suricata_msg": s_match.msg if s_match else None,
                    "mitigation_action": mitigation,
                    "top_features": ml_res.top_contributing_features[:4],
                    "base_votes": ml_res.base_model_votes,
                    "intel": enrich_ip(src_ip),
                    "scenario": scenario,
                }

                if is_threat or persist_benign:
                    alert_row = AlertEvent(
                        timestamp=now,
                        src_ip=src_ip,
                        src_port=src_port,
                        dst_ip=dst_ip,
                        dst_port=dst_port,
                        protocol=protocol,
                        attack_class=event_payload["attack_class"],
                        severity=severity,
                        confidence=ml_res.confidence,
                        anomaly_score=ml_res.anomaly_score,
                        suricata_sid=s_match.sid if s_match else None,
                        suricata_msg=s_match.msg if s_match else None,
                        mitigation_action=mitigation,
                        model_used="StackingEnsemble+IsolationForest",
                        explanation_json=json.dumps(ml_res.top_contributing_features[:4]),
                    )
                    db.add(alert_row)
                    db.commit()
                    db.refresh(alert_row)
                    event_payload["id"] = alert_row.id

                    if s_match:
                        append_eve_record(
                            {
                                "timestamp": now.isoformat(),
                                "event_type": "alert",
                                "src_ip": src_ip,
                                "src_port": src_port,
                                "dest_ip": dst_ip,
                                "dest_port": dst_port,
                                "proto": protocol,
                                "alert": {
                                    "action": "blocked" if "DROPPED" in mitigation else "allowed",
                                    "gid": 1,
                                    "signature_id": s_match.sid,
                                    "rev": 1,
                                    "signature": s_match.msg,
                                    "category": s_match.classtype,
                                    "severity": 1 if severity == "CRITICAL" else 2,
                                },
                            }
                        )
                        if settings.suricata_eve_path.exists():
                            self._eve_offset = settings.suricata_eve_path.stat().st_size
                else:
                    db.commit()

                return event_payload
            finally:
                db.close()

    def _poll_external_eve_lines(self) -> list[dict[str, Any]]:
        """Read externally appended Suricata eve.json lines (e.g., from Docker sensor)."""
        path = settings.suricata_eve_path
        if not path.exists():
            return []
        with self._lock:
            size = path.stat().st_size
            if size < self._eve_offset:
                self._eve_offset = 0
            if size == self._eve_offset:
                return []
            with path.open("rb") as f:
                f.seek(self._eve_offset)
                chunk = f.read().decode("utf-8", errors="replace")
                self._eve_offset = f.tell()
        return parse_eve_json_lines(chunk)

    async def trigger_attack_burst(self, scenario: str, count: int = 5) -> list[dict[str, Any]]:
        events: list[dict[str, Any]] = []
        for _ in range(count):
            ev = await asyncio.to_thread(self.inspect_and_record, scenario, False)
            events.append(ev)
            await self.broadcast({"type": "flow_event", "data": ev})
            if ev.get("severity") == "CRITICAL" or "DROPPED" in str(ev.get("mitigation_action", "")):
                asyncio.create_task(dispatch_soar_webhooks(ev))
            await asyncio.sleep(0.08)
        self._append_timeline_point(benign=0 if scenario != "BENIGN" else count, attacks=count if scenario != "BENIGN" else 0)
        await self.broadcast({"type": "timeline_tick", "data": self.timeline[-1]})
        return events

    def _append_timeline_point(self, benign: int, attacks: int) -> None:
        self.timeline.append(
            {
                "time": datetime.now(timezone.utc).strftime("%H:%M:%S"),
                "benign_flows": benign,
                "attack_flows": attacks,
                "packets_inspected": self.packets_inspected,
                "packets_dropped": self.packets_dropped,
            }
        )

    async def run_background_loop(self) -> None:
        scenarios = [
            "BENIGN",
            "BENIGN",
            "BENIGN",
            "BENIGN",
            "PORTSCAN",
            "SYN_FLOOD",
            "BRUTEFORCE",
            "WEB_ATTACK",
            "BOTNET",
        ]
        if not self.timeline:
            for _ in range(4):
                await asyncio.to_thread(self.inspect_and_record, "BENIGN", False)
            for s in ("SYN_FLOOD", "PORTSCAN", "BRUTEFORCE", "WEB_ATTACK"):
                await asyncio.to_thread(self.inspect_and_record, s, False)
                self._append_timeline_point(benign=random.randint(6, 14), attacks=random.randint(1, 4))

        while True:
            try:
                benign_n = 0
                attack_n = 0
                for _ in range(3):
                    choice = random.choice(scenarios)
                    ev = await asyncio.to_thread(self.inspect_and_record, choice, False)
                    if ev["attack_class"] == "BENIGN":
                        benign_n += 1
                    else:
                        attack_n += 1
                    await self.broadcast({"type": "flow_event", "data": ev})
                    if ev.get("severity") == "CRITICAL":
                        asyncio.create_task(dispatch_soar_webhooks(ev))
                for ext_ev in await asyncio.to_thread(self._poll_external_eve_lines):
                    await self.broadcast({"type": "eve_event", "data": ext_ev})
                self._append_timeline_point(benign=benign_n, attacks=attack_n)
                await self.broadcast({"type": "timeline_tick", "data": self.timeline[-1]})
            except Exception:
                pass
            await asyncio.sleep(2.5)

    def start(self) -> None:
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self.run_background_loop())

    def stop(self) -> None:
        if self._task and not self._task.done():
            self._task.cancel()


telemetry_manager = LiveTelemetryManager()
