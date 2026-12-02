"""Automated verification suite for SentinelIDS ML pipeline, Suricata parser, PCAP, RBAC, and FastAPI endpoints."""

from __future__ import annotations

import ipaddress
import json
import struct
import sys
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.main import app
from app.ml import pipeline as ml_pipeline
from app.ml.dataset import FEATURE_COLUMNS, generate_cicids2017_benchmark
from app.services.pcap_parser import parse_pcap_to_flows
from app.services.stream_simulator import build_synthetic_flow
from app.suricata.engine import parse_eve_json_lines, parse_suricata_rule


def _build_minimal_pcap() -> bytes:
    """Construct a valid little-endian .pcap file with Ethernet+IPv4+TCP packets."""
    global_hdr = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    records = bytearray()

    def add_tcp_packet(ts_sec: int, ts_usec: int, src_ip: str, dst_ip: str, sport: int, dport: int, flags: int, payload_len: int) -> None:
        tcp_hdr = struct.pack("!HHIIHHHH", sport, dport, 1000, 0, (5 << 12) | flags, 512, 0, 0)
        payload = b"A" * payload_len
        ip_total = 20 + len(tcp_hdr) + len(payload)
        ip_hdr = struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            ip_total,
            1,
            0,
            64,
            6,
            0,
            ipaddress.IPv4Address(src_ip).packed,
            ipaddress.IPv4Address(dst_ip).packed,
        )
        eth_hdr = struct.pack("!6s6sH", b"\x00\x11\x22\x33\x44\x55", b"\x66\x77\x88\x99\xaa\xbb", 0x0800)
        pkt = eth_hdr + ip_hdr + tcp_hdr + payload
        rec_hdr = struct.pack("<IIII", ts_sec, ts_usec, len(pkt), len(pkt))
        records.extend(rec_hdr)
        records.extend(pkt)

    # Burst of 24 XMAS packets to trigger SID 1000002 / DoS flow
    for i in range(24):
        add_tcp_packet(1732700000, i * 1000, "45.155.205.91", "172.16.24.161", 54000, 80, 0x2F, 16)
    # Benign HTTPS packets
    for i in range(4):
        add_tcp_packet(1732700001, i * 25000, "192.168.1.105", "172.16.24.161", 49152, 443, 0x18, 180)

    return global_hdr + bytes(records)


def test_benchmark_dataset_schema():
    df = generate_cicids2017_benchmark(seed=42, scale=0.25)
    assert not df.empty
    for col in FEATURE_COLUMNS:
        assert col in df.columns
    assert "Label" in df.columns
    assert set(df["Label"].unique()) == {
        "BENIGN",
        "DoS",
        "PortScan",
        "BruteForce",
        "WebAttack",
        "Bot",
        "Infiltration",
    }


def test_suricata_rule_and_eve_parser():
    rule = 'drop tcp any any -> $HOME_NET any (msg:"Test XMAS"; flags:FPU,12; classtype:attempted-dos; sid:1009999; rev:1;)'
    parsed = parse_suricata_rule(rule)
    assert parsed is not None
    assert parsed["sid"] == 1009999
    assert parsed["action"] == "drop"

    eve_line = json.dumps(
        {
            "timestamp": "2026-11-27T22:00:00Z",
            "event_type": "alert",
            "src_ip": "192.168.1.5",
            "src_port": 62090,
            "dest_ip": "172.16.24.161",
            "dest_port": 80,
            "proto": "TCP",
            "alert": {
                "signature": "SENTINEL DDoS: High-Rate TCP SYN Flood",
                "signature_id": 1000001,
                "severity": 1,
                "category": "attempted-dos",
                "action": "blocked",
            },
        }
    )
    events = parse_eve_json_lines(eve_line)
    assert len(events) == 1
    assert events[0]["signature_id"] == 1000001
    assert events[0]["severity"] == "CRITICAL"


def test_pcap_flow_extraction():
    raw_pcap = _build_minimal_pcap()
    df, meta = parse_pcap_to_flows(raw_pcap)
    assert len(df) == 2
    assert list(df.columns) == FEATURE_COLUMNS
    assert meta[0]["src_ip"] == "45.155.205.91"
    assert meta[0]["packets"] == 24


def test_custom_csv_training_with_roc(tmp_path, monkeypatch):
    monkeypatch.setattr(ml_pipeline, "MODEL_BUNDLE_PATH", tmp_path / "test_bundle.joblib")
    monkeypatch.setattr(ml_pipeline, "BENCHMARK_JSON_PATH", tmp_path / "test_bench.json")
    df = generate_cicids2017_benchmark(seed=7, scale=0.06)
    report = ml_pipeline.train_and_persist_models(custom_df=df, dataset_name="Unit Test CSV")
    assert report["dataset"]["name"] == "Unit Test CSV"
    stacking = next(m for m in report["full_feature_models"] if m["name"] == "Stacking Ensemble")
    assert stacking["roc_auc"] > 0.90
    assert len(stacking["roc_curve"]) >= 5


def test_api_end_to_end_rbac_pcap_and_exports():
    with TestClient(app) as client:
        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.json()["models_loaded"] is True

        bench = client.get("/api/models/benchmarks")
        assert bench.status_code == 200
        data = bench.json()
        assert len(data["full_feature_models"]) == 6
        assert len(data["selected_feature_models"]) == 6

        # Predict a simulated XMAS flood flow
        flow, *_ = build_synthetic_flow("XMAS_FLOOD")
        pred = client.post("/api/predict/flow", json={"protocol": "TCP", "features": flow})
        assert pred.status_code == 200
        pred_json = pred.json()
        assert pred_json["attack_class"] == "DoS"
        assert pred_json["suricata_match"]["sid"] == 1000002

        # PCAP upload endpoint
        pcap_bytes = _build_minimal_pcap()
        pcap_res = client.post("/api/predict/pcap", files={"file": ("capture.pcap", pcap_bytes, "application/octet-stream")})
        assert pcap_res.status_code == 200
        assert pcap_res.json()["flows_analyzed"] == 2
        assert pcap_res.json()["suricata_hits"] >= 1

        # Trigger live simulation burst
        sim = client.post("/api/simulate/attack", json={"scenario": "PORTSCAN", "count": 2})
        assert sim.status_code == 200
        assert sim.json()["count"] == 2
        alert_id = sim.json()["events"][0]["id"]

        # RBAC checks: unauthenticated blocked on admin mutation
        unauth_ips = client.post("/api/ips/toggle", json={"auto_block": False})
        assert unauth_ips.status_code == 401

        # Analyst can submit feedback, but gets 403 on admin IPS toggle
        analyst_login = client.post("/api/auth/login", json={"username": "analyst", "password": "SentinelAnalyst!2026"})
        assert analyst_login.status_code == 200
        analyst_hdr = {"Authorization": f"Bearer {analyst_login.json()['access_token']}"}
        assert client.post("/api/ips/toggle", json={"auto_block": False}, headers=analyst_hdr).status_code == 403

        fb_res = client.post(
            f"/api/alerts/{alert_id}/feedback",
            json={"verdict": "CONFIRMED", "corrected_class": "PortScan", "notes": "Verified sweep"},
            headers=analyst_hdr,
        )
        assert fb_res.status_code == 200

        # Admin can manage IPS & SOAR webhooks
        admin_login = client.post("/api/auth/login", json={"username": "admin", "password": "SentinelAdmin!2026"})
        assert admin_login.status_code == 200
        admin_hdr = {"Authorization": f"Bearer {admin_login.json()['access_token']}"}
        assert client.post("/api/ips/toggle", json={"auto_block": True}, headers=admin_hdr).status_code == 200

        wh = client.post(
            "/api/webhooks",
            json={"name": "Test Hook", "provider": "generic", "url": "https://example.invalid/hook", "min_severity": "CRITICAL"},
            headers=admin_hdr,
        )
        assert wh.status_code == 200
        wh_id = wh.json()["id"]
        assert client.delete(f"/api/webhooks/{wh_id}", headers=admin_hdr).status_code == 200

        # Check CSV upload, drift, capture status, audit log & CSV exports
        df = generate_cicids2017_benchmark(seed=99, scale=0.05).head(60)
        csv_bytes = df.to_csv(index=False).encode("utf-8")
        upload = client.post("/api/predict/csv", files={"file": ("sample.csv", csv_bytes, "text/csv")})
        assert upload.status_code == 200
        assert upload.json()["rows_analyzed"] == 60

        assert client.get("/api/models/drift").status_code == 200
        assert client.get("/api/capture/status").status_code == 200
        assert len(client.get("/api/audit-logs").json()["logs"]) >= 1
        assert client.get("/api/export/alerts.csv").status_code == 200
        assert client.get("/api/export/blocklist.csv").status_code == 200

        # Check dashboard overview, Suricata & WebSocket snapshot
        overview = client.get("/api/dashboard/overview")
        assert overview.status_code == 200
        ov_json = overview.json()
        assert "burst_groups" in ov_json
        assert ov_json["kpis"]["stacking_accuracy"] > 0.90

        rules = client.get("/api/suricata/rules")
        assert rules.status_code == 200
        assert len(rules.json()["rules"]) >= 8

        with client.websocket_connect("/ws/telemetry") as ws:
            snap = ws.receive_json()
            assert snap["type"] == "snapshot"
            assert isinstance(snap["timeline"], list)
