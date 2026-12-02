"""Suricata rule parser, custom.rules loader, eve.json NDJSON parser, and flow signature matcher."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import SuricataRuleRecord

RULE_PATTERN = re.compile(
    r"^\s*(alert|drop|reject|pass)\s+(\S+)\s+(\S+)\s+(\S+)\s+->\s+(\S+)\s+(\S+)\s+\((.+)\)\s*$"
)
OPTION_MSG_PATTERN = re.compile(r'msg:"([^"]+)"')
OPTION_SID_PATTERN = re.compile(r"sid:(\d+)")
OPTION_CLASSTYPE_PATTERN = re.compile(r"classtype:([^;]+)")


@dataclass
class SuricataMatch:
    sid: int
    action: str
    msg: str
    classtype: str


def parse_suricata_rule(line: str) -> dict[str, Any] | None:
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    match = RULE_PATTERN.match(stripped)
    if not match:
        return None

    action, proto, _src, _sport, _dst, dport, options = match.groups()
    msg_m = OPTION_MSG_PATTERN.search(options)
    sid_m = OPTION_SID_PATTERN.search(options)
    cls_m = OPTION_CLASSTYPE_PATTERN.search(options)
    if not sid_m:
        return None

    return {
        "sid": int(sid_m.group(1)),
        "action": action.lower(),
        "protocol": proto.upper(),
        "dport": dport,
        "msg": msg_m.group(1) if msg_m else "Custom Suricata Signature",
        "classtype": cls_m.group(1).strip() if cls_m else "misc-activity",
        "raw_rule": stripped,
    }


def sync_rules_from_file(db: Session, rules_path: Path | None = None) -> int:
    path = rules_path or settings.suricata_rules_path
    if not path.exists():
        return 0

    inserted = 0
    for line in path.read_text(encoding="utf-8").splitlines():
        parsed = parse_suricata_rule(line)
        if not parsed:
            continue
        existing = db.query(SuricataRuleRecord).filter(SuricataRuleRecord.sid == parsed["sid"]).first()
        if not existing:
            db.add(
                SuricataRuleRecord(
                    sid=parsed["sid"],
                    action=parsed["action"],
                    protocol=parsed["protocol"],
                    msg=parsed["msg"],
                    classtype=parsed["classtype"],
                    raw_rule=parsed["raw_rule"],
                    enabled=True,
                    hits=0,
                )
            )
            inserted += 1
    db.commit()
    return inserted


def evaluate_flow_against_rules(
    flow: dict[str, float],
    protocol: str,
    rules: list[SuricataRuleRecord],
) -> SuricataMatch | None:
    """Evaluate flow telemetry against active Suricata-style signatures."""
    enabled_rules = {r.sid: r for r in rules if r.enabled}

    dst_port = int(flow.get("Destination Port", 0))
    syn_cnt = float(flow.get("SYN Flag Count", 0))
    fin_cnt = float(flow.get("FIN Flag Count", 0))
    psh_cnt = float(flow.get("PSH Flag Count", 0))
    urg_cnt = float(flow.get("URG Flag Count", 0))
    rst_cnt = float(flow.get("RST Flag Count", 0))
    fwd_pkts = float(flow.get("Total Fwd Packets", 0))
    pkt_rate = float(flow.get("Flow Packets/s", 0))
    byte_rate = float(flow.get("Flow Bytes/s", 0))
    fwd_len = float(flow.get("Fwd Packet Length Mean", 0))

    # SID 1000002: XMAS Tree Flood (hping3 --syn --ack --fin --rst --push --urg --xmas)
    if 1000002 in enabled_rules and syn_cnt >= 1 and fin_cnt >= 1 and psh_cnt >= 1 and urg_cnt >= 1 and fwd_pkts >= 20:
        r = enabled_rules[1000002]
        return SuricataMatch(sid=r.sid, action=r.action, msg=r.msg, classtype=r.classtype)

    # SID 1000001: High-Rate TCP SYN Flood (hping3 -S -p 80 --flood)
    if 1000001 in enabled_rules and protocol.upper() == "TCP" and dst_port in (80, 443, 8080) and syn_cnt >= 3 and fwd_pkts >= 40 and pkt_rate >= 200:
        r = enabled_rules[1000001]
        return SuricataMatch(sid=r.sid, action=r.action, msg=r.msg, classtype=r.classtype)

    # SID 1000003: PortScan Sweep
    if 1000003 in enabled_rules and syn_cnt >= 1 and rst_cnt >= 1 and fwd_pkts <= 5 and float(flow.get("Flow Duration", 0)) < 15_000:
        r = enabled_rules[1000003]
        return SuricataMatch(sid=r.sid, action=r.action, msg=r.msg, classtype=r.classtype)

    # SID 1000004: SSH / Auth BruteForce
    if 1000004 in enabled_rules and dst_port in (21, 22, 3389) and psh_cnt >= 1 and fwd_pkts >= 12:
        r = enabled_rules[1000004]
        return SuricataMatch(sid=r.sid, action=r.action, msg=r.msg, classtype=r.classtype)

    # SID 1000005: Web Attack (large HTTP payload + PSH)
    if 1000005 in enabled_rules and dst_port in (80, 443, 8080) and fwd_len >= 280 and psh_cnt >= 1 and float(flow.get("Bwd Packet Length Std", 0)) >= 220:
        r = enabled_rules[1000005]
        return SuricataMatch(sid=r.sid, action=r.action, msg=r.msg, classtype=r.classtype)

    # SID 1000007: Botnet DNS/C2 Beaconing
    if 1000007 in enabled_rules and dst_port in (6667, 8080) and 4 <= fwd_pkts <= 18 and fwd_len < 130 and float(flow.get("Bwd Packet Length Std", 0)) < 75:
        r = enabled_rules[1000007]
        return SuricataMatch(sid=r.sid, action=r.action, msg=r.msg, classtype=r.classtype)

    # SID 1000008: Exfiltration / Infiltration spike
    if 1000008 in enabled_rules and dst_port in (4444, 8443) and byte_rate > 1500 and float(flow.get("Flow Duration", 0)) > 500_000:
        r = enabled_rules[1000008]
        return SuricataMatch(sid=r.sid, action=r.action, msg=r.msg, classtype=r.classtype)

    return None


def parse_eve_json_lines(raw_text: str) -> list[dict[str, Any]]:
    """Parse Suricata eve.json NDJSON lines into structured security alerts & flow summaries."""
    events: list[dict[str, Any]] = []
    for idx, line in enumerate(raw_text.splitlines()):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError:
            continue

        event_type = obj.get("event_type", "unknown")
        alert = obj.get("alert", {})
        sev_num = int(alert.get("severity", 3)) if isinstance(alert, dict) else 3
        severity = "CRITICAL" if sev_num == 1 else "HIGH" if sev_num == 2 else "MEDIUM"

        events.append(
            {
                "line": idx + 1,
                "timestamp": obj.get("timestamp", datetime.now(timezone.utc).isoformat()),
                "event_type": event_type,
                "src_ip": obj.get("src_ip", "0.0.0.0"),
                "src_port": int(obj.get("src_port", 0) or 0),
                "dst_ip": obj.get("dest_ip", "0.0.0.0"),
                "dst_port": int(obj.get("dest_port", 0) or 0),
                "protocol": obj.get("proto", "TCP"),
                "signature": alert.get("signature") if isinstance(alert, dict) else None,
                "signature_id": alert.get("signature_id") if isinstance(alert, dict) else None,
                "category": alert.get("category") if isinstance(alert, dict) else event_type,
                "action": alert.get("action", "allowed") if isinstance(alert, dict) else "logged",
                "severity": severity if event_type == "alert" else "LOW",
                "raw": obj,
            }
        )
    return events


def read_eve_tail(max_lines: int = 60, max_bytes: int = 131_072) -> str:
    """Read only the trailing lines of eve.json in O(1) memory/time."""
    path = settings.suricata_eve_path
    if not path.exists():
        return ""
    size = path.stat().st_size
    if size == 0:
        return ""
    with path.open("rb") as f:
        if size > max_bytes:
            f.seek(size - max_bytes)
            # Discard partial first line after seeking mid-file
            f.readline()
        chunk = f.read().decode("utf-8", errors="replace")
    lines = chunk.splitlines()
    return "\n".join(lines[-max_lines:])


def append_eve_record(record: dict[str, Any]) -> None:
    """Persist simulated or live eve.json event and cap file growth for responsive tail reads."""
    path = settings.suricata_eve_path
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")

    # Rotate in-place if eve.json grows beyond 1 MB so disk usage stays bounded
    if path.exists() and path.stat().st_size > 1_048_576:
        tail = read_eve_tail(max_lines=500, max_bytes=524_288)
        if tail:
            path.write_text(tail + "\n", encoding="utf-8")
