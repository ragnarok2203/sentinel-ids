"""FastAPI REST endpoints for SentinelIDS."""

from __future__ import annotations

import csv
import io
import json
from typing import Any

import pandas as pd
from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import desc, func
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import (
    AlertEvent,
    AnalystFeedback,
    AuditLog,
    BlockedIP,
    SuricataRuleRecord,
    UserAccount,
    WebhookConfig,
    get_db,
)
from app.core.security import (
    AuthenticatedUser,
    create_access_token,
    get_optional_user,
    record_audit,
    require_admin,
    require_authenticated,
    verify_password,
)
from app.ml.dataset import FEATURE_COLUMNS, normalize_uploaded_dataframe
from app.ml.pipeline import inference_engine
from app.services.capture_bridge import probe_capture_capabilities
from app.services.pcap_parser import parse_pcap_to_flows
from app.services.stream_simulator import ATTACK_SCENARIOS, telemetry_manager
from app.services.threat_intel import enrich_ip
from app.services.webhooks import send_test_webhook
from app.suricata.engine import (
    evaluate_flow_against_rules,
    parse_eve_json_lines,
    parse_suricata_rule,
    read_eve_tail,
)

router = APIRouter(prefix="/api")


class LoginRequest(BaseModel):
    username: str
    password: str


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


class FeedbackRequest(BaseModel):
    verdict: str = Field(pattern="^(CONFIRMED|FALSE_POSITIVE)$")
    corrected_class: str
    notes: str = ""


class WebhookCreateRequest(BaseModel):
    name: str
    provider: str = Field(default="generic", pattern="^(slack|discord|generic)$")
    url: str
    min_severity: str = Field(default="CRITICAL", pattern="^(LOW|MEDIUM|HIGH|CRITICAL)$")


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


@router.post("/auth/login")
def login(body: LoginRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    user = db.query(UserAccount).filter(UserAccount.username == body.username.strip()).first()
    if not user or not verify_password(body.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid username or password")
    token = create_access_token(user.username, user.role, user.full_name)
    record_audit(db, user.username, user.role, "AUTH_LOGIN", user.username, "SOC operator signed in")
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "username": user.username,
            "role": user.role,
            "full_name": user.full_name,
        },
    }


@router.get("/auth/me")
def current_user(user: AuthenticatedUser | None = Depends(get_optional_user)) -> dict[str, Any]:
    if not user:
        return {"authenticated": False, "user": None}
    return {
        "authenticated": True,
        "user": {
            "username": user.username,
            "role": user.role,
            "full_name": user.full_name,
        },
    }


@router.get("/dashboard/overview")
def dashboard_overview(db: Session = Depends(get_db)) -> dict[str, Any]:
    inference_engine.ensure_loaded()
    total_alerts = db.query(AlertEvent).count()
    critical_alerts = db.query(AlertEvent).filter(AlertEvent.severity == "CRITICAL").count()
    blocked_count = db.query(BlockedIP).count()
    recent_alerts = db.query(AlertEvent).order_by(desc(AlertEvent.timestamp)).limit(40).all()
    blocked_ips = db.query(BlockedIP).order_by(desc(BlockedIP.blocked_at)).limit(25).all()

    stack_metrics = None
    if inference_engine.benchmark:
        for m in inference_engine.benchmark["full_feature_models"]:
            if m["name"] == "Stacking Ensemble":
                stack_metrics = m
                break

    class_counts = {
        str(cls): int(cnt)
        for cls, cnt in db.query(AlertEvent.attack_class, func.count(AlertEvent.id))
        .group_by(AlertEvent.attack_class)
        .all()
    }

    burst_rows = (
        db.query(
            AlertEvent.src_ip,
            AlertEvent.attack_class,
            func.max(AlertEvent.severity),
            func.count(AlertEvent.id).label("cnt"),
            func.max(AlertEvent.timestamp).label("last_seen"),
        )
        .group_by(AlertEvent.src_ip, AlertEvent.attack_class)
        .order_by(desc("cnt"))
        .limit(12)
        .all()
    )

    feedback_map = {
        fb.alert_id: fb.verdict
        for fb in db.query(AnalystFeedback)
        .filter(AnalystFeedback.alert_id.in_([a.id for a in recent_alerts]))
        .all()
    }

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
        "burst_groups": [
            {
                "src_ip": src_ip,
                "attack_class": atk,
                "severity": sev,
                "count": int(cnt),
                "last_seen": last_seen.isoformat() if last_seen else "",
                "intel": enrich_ip(src_ip),
            }
            for src_ip, atk, sev, cnt, last_seen in burst_rows
        ],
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
                "feedback_verdict": feedback_map.get(a.id),
                "intel": enrich_ip(a.src_ip),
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
                "intel": enrich_ip(b.ip_address),
            }
            for b in blocked_ips
        ],
        "scenarios": [
            {"key": k, **v} for k, v in ATTACK_SCENARIOS.items() if k != "BENIGN"
        ],
    }


@router.post("/ips/toggle")
def toggle_ips(
    body: IPSToggleRequest,
    user: AuthenticatedUser = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    telemetry_manager.ips_auto_block = body.auto_block
    record_audit(
        db,
        user.username,
        user.role,
        "IPS_TOGGLE",
        "ips_auto_block",
        f"Set auto_block={body.auto_block}",
    )
    return {"ips_auto_block": telemetry_manager.ips_auto_block}


@router.post("/alerts/{alert_id}/acknowledge")
def acknowledge_alert(
    alert_id: int,
    user: AuthenticatedUser = Depends(require_authenticated),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    row = db.query(AlertEvent).filter(AlertEvent.id == alert_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Alert not found")
    row.acknowledged = True
    db.commit()
    record_audit(db, user.username, user.role, "ALERT_ACK", str(alert_id), f"Acknowledged {row.attack_class}")
    return {"id": alert_id, "acknowledged": True}


@router.post("/alerts/{alert_id}/feedback")
def submit_alert_feedback(
    alert_id: int,
    body: FeedbackRequest,
    user: AuthenticatedUser = Depends(require_authenticated),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    row = db.query(AlertEvent).filter(AlertEvent.id == alert_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Alert not found")

    fb = AnalystFeedback(
        alert_id=alert_id,
        verdict=body.verdict,
        corrected_class=body.corrected_class.strip(),
        notes=body.notes.strip(),
        reviewer=user.username,
    )
    row.acknowledged = True
    db.add(fb)
    db.commit()
    db.refresh(fb)
    record_audit(
        db,
        user.username,
        user.role,
        "ANALYST_FEEDBACK",
        str(alert_id),
        f"{body.verdict} -> {body.corrected_class}",
    )
    return {
        "id": fb.id,
        "alert_id": alert_id,
        "verdict": fb.verdict,
        "corrected_class": fb.corrected_class,
        "reviewer": fb.reviewer,
    }


@router.get("/alerts/feedback")
def list_alert_feedback(db: Session = Depends(get_db)) -> dict[str, Any]:
    rows = db.query(AnalystFeedback).order_by(desc(AnalystFeedback.created_at)).limit(50).all()
    return {
        "items": [
            {
                "id": r.id,
                "alert_id": r.alert_id,
                "verdict": r.verdict,
                "corrected_class": r.corrected_class,
                "notes": r.notes,
                "reviewer": r.reviewer,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ]
    }


@router.post("/blocklist")
def add_blocked_ip(
    body: BlockIPRequest,
    user: AuthenticatedUser = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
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
    record_audit(db, user.username, user.role, "IP_BLOCK", body.ip_address, body.reason)
    return {"status": "blocked", "ip_address": body.ip_address}


@router.delete("/blocklist/{ip_address}")
def unblock_ip(
    ip_address: str,
    user: AuthenticatedUser = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    row = db.query(BlockedIP).filter(BlockedIP.ip_address == ip_address).first()
    if not row:
        raise HTTPException(status_code=404, detail="IP not in blocklist")
    db.delete(row)
    db.commit()
    record_audit(db, user.username, user.role, "IP_UNBLOCK", ip_address, "Manual unblock by admin")
    return {"status": "unblocked", "ip_address": ip_address}


@router.get("/models/benchmarks")
def get_benchmarks() -> dict[str, Any]:
    inference_engine.ensure_loaded()
    assert inference_engine.benchmark is not None
    return inference_engine.benchmark


@router.get("/models/drift")
def get_feature_drift() -> dict[str, Any]:
    return inference_engine.compute_drift_report()


@router.post("/models/train")
def retrain_models(
    scale: float = 1.0,
    user: AuthenticatedUser = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    bounded_scale = max(0.25, min(scale, 2.0))
    res = inference_engine.retrain(scale=bounded_scale)
    record_audit(db, user.username, user.role, "MODEL_RETRAIN", "benchmark", f"scale={bounded_scale}")
    return res


@router.post("/models/train-csv")
async def train_models_from_csv(
    file: UploadFile = File(...),
    user: AuthenticatedUser = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    raw_bytes = await file.read()
    try:
        df = pd.read_csv(io.BytesIO(raw_bytes))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid CSV file: {exc}") from exc

    aligned, labels = normalize_uploaded_dataframe(df.head(20_000))
    if labels is None:
        raise HTTPException(status_code=400, detail="Training CSV must contain a 'Label' column")
    aligned["Label"] = labels
    try:
        report = inference_engine.retrain_from_dataframe(aligned, dataset_name=file.filename or "Uploaded CSV")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit(
        db,
        user.username,
        user.role,
        "MODEL_TRAIN_CSV",
        file.filename or "upload.csv",
        f"rows={len(aligned)}",
    )
    return report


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
        "sample_predictions": preds[:100],
    }


@router.post("/predict/pcap")
async def analyze_pcap_capture(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    raw_bytes = await file.read()
    try:
        aligned, flow_meta = parse_pcap_to_flows(raw_bytes, max_flows=5000)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    preds = inference_engine.predict_batch(aligned)
    rules = db.query(SuricataRuleRecord).all()

    summary: dict[str, int] = {}
    zero_day_count = 0
    suricata_hits = 0
    enriched_predictions: list[dict[str, Any]] = []

    for idx, (pred, meta_item) in enumerate(zip(preds, flow_meta)):
        cls = pred["predicted_class"]
        summary[cls] = summary.get(cls, 0) + 1
        if pred["is_zero_day_anomaly"]:
            zero_day_count += 1

        row_dict = aligned.iloc[idx].to_dict()
        s_match = evaluate_flow_against_rules(row_dict, meta_item["protocol"], rules)
        if s_match:
            suricata_hits += 1

        if idx < 100:
            enriched_predictions.append(
                {
                    **pred,
                    **meta_item,
                    "suricata_sid": s_match.sid if s_match else None,
                    "suricata_msg": s_match.msg if s_match else None,
                    "intel": enrich_ip(meta_item["src_ip"]),
                }
            )

    return {
        "filename": file.filename,
        "flows_analyzed": len(preds),
        "class_summary": summary,
        "zero_day_anomalies": zero_day_count,
        "suricata_hits": suricata_hits,
        "sample_predictions": enriched_predictions,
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
def create_suricata_rule(
    body: SuricataRuleCreateRequest,
    user: AuthenticatedUser = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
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
    record_audit(db, user.username, user.role, "RULE_CREATE", f"SID:{row.sid}", row.msg)
    return {"sid": row.sid, "msg": row.msg, "action": row.action}


@router.post("/suricata/rules/{sid}/toggle")
def toggle_suricata_rule(
    sid: int,
    user: AuthenticatedUser = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    row = db.query(SuricataRuleRecord).filter(SuricataRuleRecord.sid == sid).first()
    if not row:
        raise HTTPException(status_code=404, detail="Rule not found")
    row.enabled = not row.enabled
    db.commit()
    record_audit(db, user.username, user.role, "RULE_TOGGLE", f"SID:{sid}", f"enabled={row.enabled}")
    return {"sid": sid, "enabled": row.enabled}


@router.get("/suricata/eve")
def get_recent_eve_events() -> dict[str, Any]:
    tail_text = read_eve_tail(max_lines=60)
    if not tail_text:
        return {"events": []}
    events = parse_eve_json_lines(tail_text)
    events.reverse()
    return {"events": events}


@router.post("/suricata/eve-ingest")
def ingest_eve_ndjson(body: EveIngestRequest) -> dict[str, Any]:
    events = parse_eve_json_lines(body.ndjson)
    if not events:
        raise HTTPException(status_code=400, detail="No valid eve.json NDJSON lines found")
    return {"parsed_count": len(events), "events": events[:100]}


@router.get("/capture/status")
def capture_status() -> dict[str, Any]:
    return probe_capture_capabilities(settings.capture_interface)


@router.get("/audit-logs")
def get_audit_logs(db: Session = Depends(get_db)) -> dict[str, Any]:
    rows = db.query(AuditLog).order_by(desc(AuditLog.timestamp)).limit(60).all()
    return {
        "logs": [
            {
                "id": r.id,
                "timestamp": r.timestamp.isoformat(),
                "actor": r.actor,
                "role": r.role,
                "action": r.action,
                "target": r.target,
                "details": r.details,
            }
            for r in rows
        ]
    }


@router.get("/webhooks")
def list_webhooks(db: Session = Depends(get_db)) -> dict[str, Any]:
    rows = db.query(WebhookConfig).order_by(WebhookConfig.id).all()
    return {
        "webhooks": [
            {
                "id": w.id,
                "name": w.name,
                "provider": w.provider,
                "url": w.url,
                "min_severity": w.min_severity,
                "enabled": w.enabled,
            }
            for w in rows
        ]
    }


@router.post("/webhooks")
def create_webhook(
    body: WebhookCreateRequest,
    user: AuthenticatedUser = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    row = WebhookConfig(
        name=body.name.strip(),
        provider=body.provider,
        url=body.url.strip(),
        min_severity=body.min_severity,
        enabled=True,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    record_audit(db, user.username, user.role, "WEBHOOK_CREATE", row.name, f"{row.provider} ({row.min_severity})")
    return {"id": row.id, "name": row.name, "provider": row.provider, "min_severity": row.min_severity}


@router.delete("/webhooks/{webhook_id}")
def delete_webhook(
    webhook_id: int,
    user: AuthenticatedUser = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    row = db.query(WebhookConfig).filter(WebhookConfig.id == webhook_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Webhook not found")
    name = row.name
    db.delete(row)
    db.commit()
    record_audit(db, user.username, user.role, "WEBHOOK_DELETE", name, f"id={webhook_id}")
    return {"deleted": webhook_id}


@router.post("/webhooks/{webhook_id}/test")
async def test_webhook(
    webhook_id: int,
    user: AuthenticatedUser = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    row = db.query(WebhookConfig).filter(WebhookConfig.id == webhook_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Webhook not found")
    try:
        res = await send_test_webhook(row.provider, row.url)
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Webhook test failed: {exc}") from exc
    record_audit(db, user.username, user.role, "WEBHOOK_TEST", row.name, f"status={res['status_code']}")
    return res


@router.get("/export/alerts.csv")
def export_alerts_csv(db: Session = Depends(get_db)) -> Response:
    rows = db.query(AlertEvent).order_by(desc(AlertEvent.timestamp)).limit(500).all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "id",
            "timestamp",
            "src_ip",
            "src_port",
            "dst_ip",
            "dst_port",
            "protocol",
            "attack_class",
            "severity",
            "confidence",
            "anomaly_score",
            "suricata_sid",
            "mitigation_action",
            "acknowledged",
            "country",
            "asn",
        ]
    )
    for a in rows:
        intel = enrich_ip(a.src_ip)
        writer.writerow(
            [
                a.id,
                a.timestamp.isoformat(),
                a.src_ip,
                a.src_port,
                a.dst_ip,
                a.dst_port,
                a.protocol,
                a.attack_class,
                a.severity,
                a.confidence,
                a.anomaly_score,
                a.suricata_sid or "",
                a.mitigation_action,
                a.acknowledged,
                intel["country"],
                intel["asn"],
            ]
        )
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="sentinelids_alerts.csv"'},
    )


@router.get("/export/blocklist.csv")
def export_blocklist_csv(db: Session = Depends(get_db)) -> Response:
    rows = db.query(BlockedIP).order_by(desc(BlockedIP.blocked_at)).all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "ip_address", "attack_class", "reason", "auto_blocked", "blocked_at", "country", "asn"])
    for b in rows:
        intel = enrich_ip(b.ip_address)
        writer.writerow(
            [
                b.id,
                b.ip_address,
                b.attack_class,
                b.reason,
                b.auto_blocked,
                b.blocked_at.isoformat(),
                intel["country"],
                intel["asn"],
            ]
        )
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="sentinelids_blocklist.csv"'},
    )
