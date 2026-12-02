"""FastAPI REST endpoints for SentinelIDS."""

from __future__ import annotations

import io
import json
from typing import Any

import pandas as pd
from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import AlertEvent, BlockedIP, SuricataRuleRecord, get_db
from app.ml.dataset import FEATURE_COLUMNS, normalize_uploaded_dataframe
from app.ml.pipeline import inference_engine
from app.services.stream_simulator import ATTACK_SCENARIOS, telemetry_manager
from app.suricata.engine import (
    evaluate_flow_against_rules,
    parse_eve_json_lines,
    parse_suricata_rule,
)

router = APIRouter(prefix="/api")


class FlowPredictRequest(BaseModel):
    protocol: str = "TCP"
    features: dict[str, float] = Field(default_factory=dict)


class SimulateRequest(BaseModel):
    scenario: str = "SYN_FLOOD"
    count: int = Field(default=5, ge=1, le=25)


class IPSToggleRequest(BaseModel):
    auto_block: bool


class BlockIPRequest(BaseModel):
    ip_address: str
    reason: str = "Manual SOC mitigation"
    attack_class: str = "Manual"


class SuricataRuleCreateRequest(BaseModel):
    raw_rule: str


class EveIngestRequest(BaseModel):
    ndjson: str


@router.get("/health")
def health() -> dict[str, Any]:
    inference_engine.ensure_loaded()
    return {
        "status": "healthy",
        "app": settings.app_name,
        "version": settings.app_version,
        "models_loaded": inference_engine.bundle is not None,
        "ips_auto_block": telemetry_manager.ips_auto_block,
    }


@router.get("/dashboard/overview")
def dashboard_overview(db: Session = Depends(get_db)) -> dict[str, Any]:
    inference_engine.ensure_loaded()
    total_alerts = db.query(AlertEvent).count()
    critical_alerts = db.query(AlertEvent).filter(AlertEvent.severity == "CRITICAL").count()
    blocked_count = db.query(BlockedIP).count()
    recent_alerts = db.query(AlertEvent).order_by(desc(AlertEvent.timestamp)).limit(25).all()
    blocked_ips = db.query(BlockedIP).order_by(desc(BlockedIP.blocked_at)).limit(20).all()

    stack_metrics = None
    if inference_engine.benchmark:
        for m in inference_engine.benchmark["full_feature_models"]:
            if m["name"] == "Stacking Ensemble":
                stack_metrics = m
                break

    class_counts: dict[str, int] = {}
    for row in db.query(AlertEvent.attack_class).all():
        class_counts[row[0]] = class_counts.get(row[0], 0) + 1

    return {
        "kpis": {
            "total_alerts": total_alerts,
            "critical_alerts": critical_alerts,
            "blocked_ips": blocked_count,
            "packets_inspected": telemetry_manager.packets_inspected,
            "packets_dropped": telemetry_manager.packets_dropped,
            "ips_auto_block": telemetry_manager.ips_auto_block,
            "stacking_accuracy": stack_metrics["accuracy"] if stack_metrics else 0.0,
            "stacking_tpr": stack_metrics["tpr"] if stack_metrics else 0.0,
            "stacking_fpr": stack_metrics["fpr"] if stack_metrics else 0.0,
        },
        "timeline": list(telemetry_manager.timeline),
        "attack_breakdown": [{"name": k, "value": v} for k, v in class_counts.items()],
        "recent_alerts": [
            {
                "id": a.id,
                "timestamp": a.timestamp.isoformat(),
                "src_ip": a.src_ip,
                "src_port": a.src_port,
                "dst_ip": a.dst_ip,
                "dst_port": a.dst_port,
                "protocol": a.protocol,
                "attack_class": a.attack_class,
                "severity": a.severity,
                "confidence": a.confidence,
                "anomaly_score": a.anomaly_score,
                "suricata_sid": a.suricata_sid,
                "suricata_msg": a.suricata_msg,
                "mitigation_action": a.mitigation_action,
                "acknowledged": a.acknowledged,
                "top_features": json.loads(a.explanation_json or "[]"),
            }
            for a in recent_alerts
        ],
        "blocked_ips": [
            {
                "id": b.id,
                "ip_address": b.ip_address,
                "reason": b.reason,
                "attack_class": b.attack_class,
                "blocked_at": b.blocked_at.isoformat(),
                "auto_blocked": b.auto_blocked,
            }
            for b in blocked_ips
        ],
        "scenarios": [
            {"key": k, **v} for k, v in ATTACK_SCENARIOS.items() if k != "BENIGN"
        ],
    }


@router.post("/ips/toggle")
def toggle_ips(body: IPSToggleRequest) -> dict[str, Any]:
    telemetry_manager.ips_auto_block = body.auto_block
    return {"ips_auto_block": telemetry_manager.ips_auto_block}


@router.post("/alerts/{alert_id}/acknowledge")
def acknowledge_alert(alert_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    row = db.query(AlertEvent).filter(AlertEvent.id == alert_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Alert not found")
    row.acknowledged = True
    db.commit()
    return {"id": alert_id, "acknowledged": True}


@router.post("/blocklist")
def add_blocked_ip(body: BlockIPRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    existing = db.query(BlockedIP).filter(BlockedIP.ip_address == body.ip_address).first()
    if existing:
        return {"status": "already_blocked", "ip_address": body.ip_address}
    row = BlockedIP(
        ip_address=body.ip_address,
        reason=body.reason,
        attack_class=body.attack_class,
        auto_blocked=False,
    )
    db.add(row)
    db.commit()
    return {"status": "blocked", "ip_address": body.ip_address}


@router.delete("/blocklist/{ip_address}")
def unblock_ip(ip_address: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    row = db.query(BlockedIP).filter(BlockedIP.ip_address == ip_address).first()
    if not row:
        raise HTTPException(status_code=404, detail="IP not in blocklist")
    db.delete(row)
    db.commit()
    return {"status": "unblocked", "ip_address": ip_address}


@router.get("/models/benchmarks")
def get_benchmarks() -> dict[str, Any]:
    inference_engine.ensure_loaded()
    assert inference_engine.benchmark is not None
    return inference_engine.benchmark


@router.post("/models/train")
def retrain_models(scale: float = 1.0) -> dict[str, Any]:
    bounded_scale = max(0.25, min(scale, 2.0))
    return inference_engine.retrain(scale=bounded_scale)


@router.get("/predict/schema")
def get_feature_schema() -> dict[str, Any]:
    return {"features": FEATURE_COLUMNS}


@router.post("/predict/flow")
def predict_single_flow(body: FlowPredictRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    res = inference_engine.predict_flow(body.features)
    rules = db.query(SuricataRuleRecord).all()
    s_match = evaluate_flow_against_rules(body.features, body.protocol, rules)
    return {
        "attack_class": res.attack_class,
        "confidence": res.confidence,
        "anomaly_score": res.anomaly_score,
        "is_zero_day_anomaly": res.is_zero_day_anomaly,
        "probabilities": res.probabilities,
        "top_contributing_features": res.top_contributing_features,
        "base_model_votes": res.base_model_votes,
        "suricata_match": {
            "sid": s_match.sid,
            "action": s_match.action,
            "msg": s_match.msg,
            "classtype": s_match.classtype,
        }
        if s_match
        else None,
    }


@router.post("/predict/csv")
async def analyze_csv_flows(file: UploadFile = File(...)) -> dict[str, Any]:
    raw_bytes = await file.read()
    try:
        df = pd.read_csv(io.BytesIO(raw_bytes))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid CSV file: {exc}") from exc

    if df.empty:
        raise HTTPException(status_code=400, detail="Uploaded CSV is empty")

    # Cap at 5000 rows per interactive upload for sub-second response
    df_capped = df.head(5000)
    aligned, labels = normalize_uploaded_dataframe(df_capped)
    preds = inference_engine.predict_batch(aligned)

    summary: dict[str, int] = {}
    zero_day_count = 0
    for p in preds:
        cls = p["predicted_class"]
        summary[cls] = summary.get(cls, 0) + 1
        if p["is_zero_day_anomaly"]:
            zero_day_count += 1

    ground_truth_accuracy = None
    if labels is not None:
        matches = sum(
            1 for p, gt in zip(preds, labels.tolist()) if p["predicted_class"].lower() == str(gt).strip().lower()
        )
        ground_truth_accuracy = round(matches / len(preds), 4)

    return {
        "filename": file.filename,
        "rows_analyzed": len(preds),
        "class_summary": summary,
        "zero_day_anomalies": zero_day_count,
        "ground_truth_accuracy": ground_truth_accuracy,
        "sample_predictions": preds[:50],
    }


@router.post("/simulate/attack")
async def simulate_attack(body: SimulateRequest) -> dict[str, Any]:
    if body.scenario not in ATTACK_SCENARIOS:
        raise HTTPException(status_code=400, detail=f"Unknown scenario: {body.scenario}")
    events = await telemetry_manager.trigger_attack_burst(body.scenario, count=body.count)
    return {
        "scenario": body.scenario,
        "count": len(events),
        "events": events,
    }


@router.get("/suricata/rules")
def list_suricata_rules(db: Session = Depends(get_db)) -> dict[str, Any]:
    rules = db.query(SuricataRuleRecord).order_by(SuricataRuleRecord.sid).all()
    return {
        "rules": [
            {
                "id": r.id,
                "sid": r.sid,
                "action": r.action,
                "protocol": r.protocol,
                "msg": r.msg,
                "classtype": r.classtype,
                "raw_rule": r.raw_rule,
                "enabled": r.enabled,
                "hits": r.hits,
            }
            for r in rules
        ]
    }


@router.post("/suricata/rules")
def create_suricata_rule(body: SuricataRuleCreateRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    parsed = parse_suricata_rule(body.raw_rule)
    if not parsed:
        raise HTTPException(status_code=400, detail="Invalid Suricata rule syntax (must include action, proto, ->, and sid)")
    existing = db.query(SuricataRuleRecord).filter(SuricataRuleRecord.sid == parsed["sid"]).first()
    if existing:
        raise HTTPException(status_code=409, detail=f"Rule with sid:{parsed['sid']} already exists")
    row = SuricataRuleRecord(
        sid=parsed["sid"],
        action=parsed["action"],
        protocol=parsed["protocol"],
        msg=parsed["msg"],
        classtype=parsed["classtype"],
        raw_rule=parsed["raw_rule"],
        enabled=True,
        hits=0,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return {"sid": row.sid, "msg": row.msg, "action": row.action}


@router.post("/suricata/rules/{sid}/toggle")
def toggle_suricata_rule(sid: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    row = db.query(SuricataRuleRecord).filter(SuricataRuleRecord.sid == sid).first()
    if not row:
        raise HTTPException(status_code=404, detail="Rule not found")
    row.enabled = not row.enabled
    db.commit()
    return {"sid": sid, "enabled": row.enabled}


@router.get("/suricata/eve")
def get_recent_eve_events() -> dict[str, Any]:
    if not settings.suricata_eve_path.exists():
        return {"events": []}
    lines = settings.suricata_eve_path.read_text(encoding="utf-8").splitlines()[-60:]
    events = parse_eve_json_lines("\n".join(lines))
    events.reverse()
    return {"events": events}


@router.post("/suricata/eve-ingest")
def ingest_eve_ndjson(body: EveIngestRequest) -> dict[str, Any]:
    events = parse_eve_json_lines(body.ndjson)
    if not events:
        raise HTTPException(status_code=400, detail="No valid eve.json NDJSON lines found")
    return {"parsed_count": len(events), "events": events[:100]}
