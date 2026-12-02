"""Automated verification suite for SentinelIDS ML pipeline, Suricata parser, and FastAPI endpoints."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.main import app
from app.ml.dataset import FEATURE_COLUMNS, generate_cicids2017_benchmark
from app.ml.pipeline import inference_engine
from app.services.stream_simulator import build_synthetic_flow
from app.suricata.engine import parse_eve_json_lines, parse_suricata_rule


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


def test_api_end_to_end_and_ml_benchmarks():
    with TestClient(app) as client:
        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.json()["models_loaded"] is True

        bench = client.get("/api/models/benchmarks")
        assert bench.status_code == 200
        data = bench.json()
        assert len(data["full_feature_models"]) == 6  # DT, RF, ET, XGB, LGBM, Stacking
        assert len(data["selected_feature_models"]) == 6
        stacking = next(m for m in data["full_feature_models"] if m["name"] == "Stacking Ensemble")
        assert stacking["accuracy"] > 0.90

        # Predict a simulated XMAS flood flow
        flow, *_ = build_synthetic_flow("XMAS_FLOOD")
        pred = client.post("/api/predict/flow", json={"protocol": "TCP", "features": flow})
        assert pred.status_code == 200
        pred_json = pred.json()
        assert pred_json["attack_class"] == "DoS"
        assert pred_json["suricata_match"]["sid"] == 1000002

        # Trigger live simulation burst
        sim = client.post("/api/simulate/attack", json={"scenario": "PORTSCAN", "count": 2})
        assert sim.status_code == 200
        assert sim.json()["count"] == 2

        # Check CSV upload analysis
        df = generate_cicids2017_benchmark(seed=99, scale=0.05).head(60)
        csv_bytes = df.to_csv(index=False).encode("utf-8")
        upload = client.post("/api/predict/csv", files={"file": ("sample.csv", csv_bytes, "text/csv")})
        assert upload.status_code == 200
        up_json = upload.json()
        assert up_json["rows_analyzed"] == 60
        assert up_json["ground_truth_accuracy"] > 0.85
