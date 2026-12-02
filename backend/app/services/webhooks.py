"""Non-blocking SOAR webhook dispatcher for Slack, Discord, and generic SIEM endpoints."""

from __future__ import annotations

import logging
from typing import Any

import httpx

from app.core.database import SessionLocal, WebhookConfig

logger = logging.getLogger(__name__)

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _build_payload(provider: str, event: dict[str, Any]) -> dict[str, Any]:
    title = f"[SentinelIDS {event.get('severity', 'HIGH')}] {event.get('attack_class')} — {event.get('mitigation_action')}"
    summary = (
        f"{event.get('src_ip')}:{event.get('src_port')} -> {event.get('dst_ip')}:{event.get('dst_port')} "
        f"({event.get('protocol')}) | Conf: {round(float(event.get('confidence', 0)) * 100, 1)}% | "
        f"Anomaly: {event.get('anomaly_score')}"
    )
    if provider == "slack":
        return {"text": f"*{title}*\n{summary}"}
    if provider == "discord":
        return {"content": f"**{title}**\n{summary}"}
    return {"source": "SentinelIDS", "title": title, "summary": summary, "event": event}


async def dispatch_soar_webhooks(event: dict[str, Any]) -> int:
    """Deliver alert payload to all matching enabled SOAR webhooks."""
    sev = str(event.get("severity", "LOW")).upper()
    ev_rank = SEVERITY_RANK.get(sev, 1)

    db = SessionLocal()
    try:
        configs = db.query(WebhookConfig).filter(WebhookConfig.enabled.is_(True)).all()
        targets = [
            (c.provider, c.url)
            for c in configs
            if ev_rank >= SEVERITY_RANK.get(c.min_severity.upper(), 4)
        ]
    finally:
        db.close()

    if not targets:
        return 0

    sent = 0
    async with httpx.AsyncClient(timeout=4.0) as client:
        for provider, url in targets:
            try:
                resp = await client.post(url, json=_build_payload(provider, event))
                if 200 <= resp.status_code < 300:
                    sent += 1
            except Exception as exc:
                logger.warning("SOAR webhook delivery failed for %s: %s", url, exc)
    return sent


async def send_test_webhook(provider: str, url: str) -> dict[str, Any]:
    sample = {
        "severity": "CRITICAL",
        "attack_class": "DoS",
        "mitigation_action": "DROPPED (IPS)",
        "src_ip": "45.155.205.91",
        "src_port": 54122,
        "dst_ip": "172.16.24.161",
        "dst_port": 80,
        "protocol": "TCP",
        "confidence": 0.996,
        "anomaly_score": 0.81,
    }
    async with httpx.AsyncClient(timeout=5.0) as client:
        resp = await client.post(url, json=_build_payload(provider, sample))
        return {"status_code": resp.status_code, "ok": 200 <= resp.status_code < 300}
