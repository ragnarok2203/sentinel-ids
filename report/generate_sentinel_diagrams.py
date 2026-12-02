"""Generate 300 DPI architecture, DFD, ER, ML pipeline, UI mockup, and real benchmark plots for SentinelIDS."""

import json
import math
import os
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from PIL import Image, ImageDraw, ImageFont

BASE_DIR = Path(__file__).resolve().parent
DIAG_DIR = BASE_DIR / "generated_diagrams"
DIAG_DIR.mkdir(parents=True, exist_ok=True)
BENCHMARK_PATH = BASE_DIR.parent / "backend" / "artifacts" / "benchmark_report.json"


def get_font(size: int, bold: bool = False):
    try:
        font_path = "C:/Windows/Fonts/arialbd.ttf" if bold else "C:/Windows/Fonts/arial.ttf"
        return ImageFont.truetype(font_path, size)
    except Exception:
        return ImageFont.load_default()


def draw_rounded_rect(draw, box, radius, fill, outline=None, width=1):
    x1, y1, x2, y2 = box
    draw.rounded_rectangle([x1, y1, x2, y2], radius=radius, fill=fill, outline=outline, width=width)


def draw_arrow(draw, start, end, color=(40, 70, 120), width=2, arrow_size=8):
    x1, y1 = start
    x2, y2 = end
    draw.line([x1, y1, x2, y2], fill=color, width=width)
    angle = math.atan2(y2 - y1, x2 - x1)
    xa = x2 - arrow_size * math.cos(angle - math.pi / 6)
    ya = y2 - arrow_size * math.sin(angle - math.pi / 6)
    xb = x2 - arrow_size * math.cos(angle + math.pi / 6)
    yb = y2 - arrow_size * math.sin(angle + math.pi / 6)
    draw.polygon([(x2, y2), (xa, ya), (xb, yb)], fill=color)


def create_architecture():
    img = Image.new("RGB", (1200, 750), (255, 255, 255))
    draw = ImageDraw.Draw(img)

    draw.text(
        (600, 30),
        "SentinelIDS v2.0 High-Level Hybrid Intrusion Detection Architecture",
        fill=(20, 35, 60),
        font=get_font(21, True),
        anchor="mm",
    )

    # Tier 1: React 19 SOC Dashboard
    draw_rounded_rect(draw, (80, 68, 1120, 165), 10, fill=(240, 246, 254), outline=(41, 128, 185), width=2)
    draw.text(
        (100, 82),
        "TIER 1: CYBER SOC PRESENTATION PLANE (REACT 19 + TYPESCRIPT + TAILWIND CSS v4 + RECHARTS)",
        fill=(20, 70, 130),
        font=get_font(14, True),
    )

    t1_boxes = [
        ("Live Threat Monitor", "WebSocket Feed, PPS Chart & IPS Control"),
        ("ML Model Arena", "Full vs Top-90% Metrics & Confusion Matrix"),
        ("Flow & CSV Analyzer", "Deep Inspector & Batch CICIDS2017 Upload"),
        ("Suricata & EVE Console", "Live Rule Manager & NDJSON Stream Parser"),
    ]
    for i, (title, desc) in enumerate(t1_boxes):
        bx = 100 + i * 250
        draw_rounded_rect(draw, (bx, 108, bx + 240, 154), 6, fill=(255, 255, 255), outline=(180, 205, 235), width=1)
        draw.text((bx + 120, 122), title, fill=(30, 50, 80), font=get_font(11, True), anchor="mm")
        draw.text((bx + 120, 140), desc, fill=(100, 115, 135), font=get_font(9, False), anchor="mm")

    draw_arrow(draw, (600, 165), (600, 212), color=(41, 128, 185), width=3, arrow_size=10)
    draw.text((620, 188), "REST API (/api/*) & Full-Duplex WebSocket (/ws/telemetry)", fill=(41, 128, 185), font=get_font(11, False))

    # Tier 2: FastAPI + Hybrid ML & Suricata Detection Tier
    draw_rounded_rect(draw, (80, 212, 1120, 488), 10, fill=(245, 250, 245), outline=(39, 174, 96), width=2)
    draw.text(
        (100, 226),
        "TIER 2: FASTAPI APPLICATION & HYBRID ML + SURICATA DETECTION ENGINE (PYTHON 3.14)",
        fill=(20, 90, 45),
        font=get_font(14, True),
    )

    t2_boxes = [
        (
            "Out-of-Fold Stacking Classifier (pipeline.py)",
            "5 Base Learners: DT, RF, Extra Trees, XGBoost, LightGBM\n"
            "3-Fold Out-of-Fold LogisticRegression Meta-Learner\n"
            "Train-only MinMaxScaler & SMOTE (Zero Data Leakage)",
            (230, 245, 235),
            (39, 174, 96),
        ),
        (
            "Zero-Day Anomaly & XAI Engine (pipeline.py)",
            "Unsupervised Isolation Forest trained on BENIGN flows\n"
            "Flags covert/unknown threats beyond known signatures\n"
            "Per-flow Z-deviation feature attribution explanation",
            (254, 249, 231),
            (243, 156, 18),
        ),
        (
            "Suricata 7.x Rule & EVE Engine (suricata/engine.py)",
            "Parses custom.rules (SYN Flood, XMAS, PortScan, SQLi)\n"
            "Evaluates live flows & emits structured eve.json NDJSON\n"
            "Supports dynamic rule toggling & external log ingestion",
            (253, 237, 236),
            (231, 76, 60),
        ),
        (
            "Real-Time Stream & IPS Controller (stream_simulator.py)",
            "Continuous telemetry loop + 7 attack burst scenarios\n"
            "Sub-second IPS auto-quarantine (BlockedIP list)\n"
            "WebSocket broadcast fan-out to connected SOC consoles",
            (240, 243, 250),
            (52, 152, 219),
        ),
    ]
    for i, (title, desc, bg, ol) in enumerate(t2_boxes):
        bx = 100 + (i % 2) * 510
        by = 258 + (i // 2) * 108
        draw_rounded_rect(draw, (bx, by, bx + 490, by + 98), 8, fill=bg, outline=ol, width=2)
        draw.text((bx + 14, by + 12), title, fill=(20, 35, 60), font=get_font(12, True))
        draw.text((bx + 14, by + 38), desc, fill=(60, 75, 90), font=get_font(10, False))

    draw_arrow(draw, (600, 488), (600, 534), color=(39, 174, 96), width=3, arrow_size=10)
    draw.text((620, 510), "SQLAlchemy 2.0 ORM / Joblib Artifacts / Docker Sensor Bridge", fill=(39, 174, 96), font=get_font(11, False))

    # Tier 3: Persistence, Model Artifacts & Packet Sensor Fabric
    draw_rounded_rect(draw, (80, 534, 1120, 712), 10, fill=(250, 245, 255), outline=(142, 68, 173), width=2)
    draw.text(
        (100, 548),
        "TIER 3: DATA PERSISTENCE, ML ARTIFACT STORE & SURICATA PACKET SENSOR FABRIC",
        fill=(90, 30, 120),
        font=get_font(14, True),
    )

    t3_boxes = [
        ("SQLite Telemetry Database", "• alert_events (severity, confidence, XAI)\n• blocked_ips (IPS quarantine registry)\n• suricata_rules (SID, action, hit counters)"),
        ("Serialized ML & Benchmark Store", "• sentinel_bundle.joblib (12 trained models)\n• Isolation Forest + MinMaxScaler artifacts\n• benchmark_report.json (confusion matrices)"),
        ("Suricata 7.x Sensor & CICIDS2017", "• suricata/rules/custom.rules (SID 1000001+)\n• data/eve.json structured NDJSON alerts\n• Docker host-network sensor profile (Linux)"),
    ]
    for i, (title, desc) in enumerate(t3_boxes):
        nx = 100 + i * 340
        draw_rounded_rect(draw, (nx, 578, nx + 325, 694), 6, fill=(255, 255, 255), outline=(180, 140, 210), width=1)
        draw.text((nx + 14, 590), title, fill=(50, 20, 80), font=get_font(11.5, True))
        draw.text((nx + 14, 616), desc, fill=(70, 80, 95), font=get_font(9.5, False))

    img.save(DIAG_DIR / "figure_4_1_architecture.png", dpi=(300, 300))


def create_dfd_level0():
    img = Image.new("RGB", (1200, 580), (255, 255, 255))
    draw = ImageDraw.Draw(img)

    draw.text((600, 30), "Data Flow Diagram - Level 0 (Context Level Diagram)", fill=(20, 35, 60), font=get_font(21, True), anchor="mm")

    draw_rounded_rect(draw, (65, 215, 250, 345), 10, fill=(235, 243, 250), outline=(41, 128, 185), width=2)
    draw.text((157, 280), "SOC Security Analyst /\nNetwork Admin", fill=(20, 35, 60), font=get_font(14, True), anchor="mm", align="center")

    draw.ellipse([430, 165, 770, 385], fill=(230, 245, 235), outline=(39, 174, 96), width=3)
    draw.text((600, 275), "0.0\nSentinelIDS Hybrid\nSuricata + ML Intrusion\nDetection Platform", fill=(20, 60, 30), font=get_font(14.5, True), anchor="mm", align="center")

    draw_rounded_rect(draw, (935, 120, 1140, 230), 8, fill=(254, 249, 231), outline=(243, 156, 18), width=2)
    draw.text((1037, 175), "Network Traffic / CSV &\nSuricata eve.json Logs", fill=(120, 60, 10), font=get_font(13, True), anchor="mm", align="center")

    draw_rounded_rect(draw, (935, 325, 1140, 435), 8, fill=(253, 237, 236), outline=(231, 76, 60), width=2)
    draw.text((1037, 380), "SQLite Alert Store &\nIPS IP Blocklist", fill=(120, 20, 20), font=get_font(13, True), anchor="mm", align="center")

    draw_arrow(draw, (250, 248), (430, 248), color=(41, 128, 185), width=2)
    draw.text((340, 232), "1. Upload CSV / Rules / Simulate", fill=(41, 128, 185), font=get_font(10.5, False), anchor="mm")

    draw_arrow(draw, (430, 312), (250, 312), color=(39, 174, 96), width=2)
    draw.text((340, 328), "2. Live Alerts, XAI & Benchmarks", fill=(39, 174, 96), font=get_font(10.5, False), anchor="mm")

    draw_arrow(draw, (935, 180), (745, 225), color=(243, 156, 18), width=2)
    draw.text((840, 185), "Flow Vectors & NDJSON", fill=(150, 90, 10), font=get_font(10.5, False), anchor="mm")

    draw_arrow(draw, (745, 330), (935, 365), color=(231, 76, 60), width=2)
    draw.text((840, 335), "Persist Alerts & Drops", fill=(180, 40, 30), font=get_font(10.5, False), anchor="mm")

    draw_arrow(draw, (935, 400), (735, 360), color=(231, 76, 60), width=2)
    draw.text((840, 395), "Query Quarantine State", fill=(180, 40, 30), font=get_font(10.5, False), anchor="mm")

    img.save(DIAG_DIR / "dfd_level0.png", dpi=(300, 300))


def create_dfd_level1():
    img = Image.new("RGB", (1200, 740), (255, 255, 255))
    draw = ImageDraw.Draw(img)

    draw.text((600, 30), "Data Flow Diagram - Level 1 (Hybrid Detection & Mitigation Decomposition)", fill=(20, 35, 60), font=get_font(20, True), anchor="mm")

    draw_rounded_rect(draw, (45, 300, 185, 420), 8, fill=(235, 243, 250), outline=(41, 128, 185), width=2)
    draw.text((115, 360), "Packet Flow /\nSOC Analyst", fill=(20, 35, 60), font=get_font(13, True), anchor="mm", align="center")

    draw_rounded_rect(draw, (265, 115, 475, 215), 8, fill=(230, 245, 235), outline=(39, 174, 96), width=2)
    draw.text((370, 165), "1.0\nFlow Ingestion &\n28-Feature Alignment", fill=(20, 70, 30), font=get_font(13, True), anchor="mm", align="center")

    draw_rounded_rect(draw, (580, 115, 790, 215), 8, fill=(254, 249, 231), outline=(243, 156, 18), width=2)
    draw.text((685, 165), "2.0\nSuricata Rule Matcher\n(SID 1000001–1000008)", fill=(120, 60, 10), font=get_font(13, True), anchor="mm", align="center")

    draw_rounded_rect(draw, (265, 475, 475, 575), 8, fill=(245, 235, 250), outline=(155, 89, 182), width=2)
    draw.text((370, 525), "3.0\nStacking ML Ensemble\n(DT+RF+ET+XGB+LGBM)", fill=(70, 20, 90), font=get_font(13, True), anchor="mm", align="center")

    draw_rounded_rect(draw, (580, 475, 790, 575), 8, fill=(253, 237, 236), outline=(231, 76, 60), width=2)
    draw.text((685, 525), "4.0\nIsolation Forest\nZero-Day Detector & XAI", fill=(120, 20, 20), font=get_font(13, True), anchor="mm", align="center")

    draw_rounded_rect(draw, (895, 295, 1125, 405), 8, fill=(240, 245, 250), outline=(52, 152, 219), width=2)
    draw.text((1010, 350), "5.0\nIPS Auto-Quarantine,\neve.json & WS Broadcast", fill=(20, 60, 110), font=get_font(13, True), anchor="mm", align="center")

    draw_rounded_rect(draw, (425, 318, 635, 382), 6, fill=(255, 255, 240), outline=(180, 160, 50), width=2)
    draw.text((530, 350), "D1: SQLite & Joblib Bundle", fill=(100, 80, 10), font=get_font(12, True), anchor="mm")

    draw_arrow(draw, (185, 330), (265, 180), color=(41, 128, 185), width=2)
    draw.text((195, 240), "Flow / CSV", fill=(41, 128, 185), font=get_font(10.5, False))

    draw_arrow(draw, (475, 165), (580, 165), color=(39, 174, 96), width=2)
    draw.text((527, 150), "Normalized", fill=(39, 174, 96), font=get_font(10.5, False), anchor="mm")

    draw_arrow(draw, (370, 215), (370, 475), color=(155, 89, 182), width=2)
    draw.text((380, 345), "MinMax Scaled", fill=(155, 89, 182), font=get_font(10.5, False))

    draw_arrow(draw, (475, 525), (580, 525), color=(155, 89, 182), width=2)
    draw.text((527, 542), "Probs + Votes", fill=(155, 89, 182), font=get_font(10.5, False), anchor="mm")

    draw_arrow(draw, (790, 180), (930, 295), color=(243, 156, 18), width=2)
    draw.text((875, 220), "SID Match", fill=(150, 90, 10), font=get_font(10.5, False))

    draw_arrow(draw, (790, 520), (930, 405), color=(231, 76, 60), width=2)
    draw.text((875, 475), "Verdict + Z-Score", fill=(231, 76, 60), font=get_font(10.5, False))

    draw_arrow(draw, (895, 350), (635, 350), color=(52, 152, 219), width=2)
    draw.text((765, 334), "Persist Alert & BlockIP", fill=(52, 152, 219), font=get_font(10.5, False), anchor="mm")

    img.save(DIAG_DIR / "dfd_level1.png", dpi=(300, 300))


def create_er_diagram():
    img = Image.new("RGB", (1200, 740), (255, 255, 255))
    draw = ImageDraw.Draw(img)

    draw.text((600, 30), "Entity-Relationship & Persistence Data Model (SQLAlchemy 2.0 + Artifacts)", fill=(20, 35, 60), font=get_font(20, True), anchor="mm")

    def draw_entity(x, y, w, h, title, attrs):
        draw_rounded_rect(draw, (x, y, x + w, y + h), 8, fill=(255, 255, 255), outline=(41, 128, 185), width=2)
        draw.rectangle([(x, y), (x + w, y + 34)], fill=(41, 128, 185))
        draw.text((x + w / 2, y + 17), title, fill=(255, 255, 255), font=get_font(13.5, True), anchor="mm")
        for idx, (attr_name, is_pk, is_fk) in enumerate(attrs):
            ay = y + 44 + idx * 23
            prefix = "[PK] " if is_pk else ("[FK] " if is_fk else "  •  ")
            color = (180, 40, 20) if is_pk else ((30, 90, 160) if is_fk else (40, 50, 60))
            draw.text((x + 12, ay), f"{prefix}{attr_name}", fill=color, font=get_font(11, False))

    draw_entity(70, 90, 310, 350, "ALERT_EVENT", [
        ("id (INTEGER)", True, False),
        ("timestamp (DATETIME)", False, False),
        ("src_ip / dst_ip (VARCHAR)", False, False),
        ("src_port / dst_port (INTEGER)", False, False),
        ("protocol (VARCHAR)", False, False),
        ("attack_class (VARCHAR)", False, False),
        ("severity (VARCHAR)", False, False),
        ("confidence (FLOAT)", False, False),
        ("anomaly_score (FLOAT)", False, False),
        ("suricata_sid (INTEGER)", False, True),
        ("mitigation_action (VARCHAR)", False, False),
        ("acknowledged (BOOLEAN)", False, False),
        ("explanation_json (TEXT)", False, False),
    ])

    draw_entity(460, 90, 290, 235, "SURICATA_RULE_RECORD", [
        ("id (INTEGER)", True, False),
        ("sid (INTEGER UNIQUE)", False, False),
        ("action (alert / drop)", False, False),
        ("protocol (TCP/HTTP/DNS)", False, False),
        ("msg (VARCHAR)", False, False),
        ("classtype (VARCHAR)", False, False),
        ("raw_rule (TEXT)", False, False),
        ("enabled (BOOLEAN) / hits (INT)", False, False),
    ])

    draw_entity(460, 410, 290, 200, "BLOCKED_IP", [
        ("id (INTEGER)", True, False),
        ("ip_address (VARCHAR UNIQUE)", False, False),
        ("reason (VARCHAR)", False, False),
        ("attack_class (VARCHAR)", False, False),
        ("blocked_at (DATETIME)", False, False),
        ("auto_blocked (BOOLEAN)", False, False),
    ])

    draw_entity(830, 210, 300, 270, "ML_BENCHMARK_BUNDLE", [
        ("bundle_id (JOBLIB)", True, False),
        ("full_scaler (MinMaxScaler)", False, False),
        ("full_models (6 Classifiers)", False, False),
        ("fs_models (Top 90% Suite)", False, False),
        ("selected_features (18 cols)", False, False),
        ("iso_forest (IsolationForest)", False, False),
        ("benign_means / stds (DICT)", False, False),
        ("benchmark_report (JSON)", False, False),
    ])

    draw.line([(380, 200), (460, 200)], fill=(41, 128, 185), width=2)
    draw.text((420, 185), "SID (N:1)", fill=(41, 128, 185), font=get_font(10.5, True), anchor="mm")

    draw.line([(380, 360), (460, 480)], fill=(231, 76, 60), width=2)
    draw.text((405, 435), "Triggers Block", fill=(231, 76, 60), font=get_font(10.5, True))

    draw.line([(380, 280), (830, 340)], fill=(39, 174, 96), width=2)
    draw.text((610, 345), "Scored & Explained By", fill=(39, 174, 96), font=get_font(10.5, True), anchor="mm")

    img.save(DIAG_DIR / "er_diagram.png", dpi=(300, 300))


def create_ml_pipeline_diagram():
    img = Image.new("RGB", (1200, 560), (255, 255, 255))
    draw = ImageDraw.Draw(img)

    draw.text((600, 30), "Leak-Free ML Training, SMOTE Balancing & Out-of-Fold Stacking Workflow", fill=(20, 35, 60), font=get_font(20, True), anchor="mm")

    steps = [
        ("1. CICIDS2017 Dataset", "9,600 Flows\n28 Flow Features\n7 Traffic Classes", (235, 243, 250), (41, 128, 185)),
        ("2. Stratified Split", "80% Train (7,680)\n20% Test (1,920)\nZero Leakage Boundary", (230, 245, 235), (39, 174, 96)),
        ("3. Train-Only Prep", "MinMaxScaler.fit(Train)\nSMOTE Minority Boost\nTop-90% Feature Select", (254, 249, 231), (243, 156, 18)),
        ("4. 5 Base Learners", "Decision Tree, RF,\nExtra Trees, XGBoost,\nLightGBM + IsoForest", (245, 235, 250), (155, 89, 182)),
        ("5. 3-Fold Stacking", "Out-of-Fold LogReg\nMeta-Learner (99.53%)\n0.00% False Positives", (253, 237, 236), (231, 76, 60)),
    ]

    for i, (title, body, bg, ol) in enumerate(steps):
        x = 50 + i * 226
        draw_rounded_rect(draw, (x, 150, x + 196, 360), 10, fill=bg, outline=ol, width=2)
        draw.rectangle([(x, 150), (x + 196, 194)], fill=ol)
        draw.text((x + 98, 172), title, fill=(255, 255, 255), font=get_font(12, True), anchor="mm")
        draw.text((x + 98, 275), body, fill=(30, 45, 65), font=get_font(11, False), anchor="mm", align="center")
        if i < len(steps) - 1:
            draw_arrow(draw, (x + 196, 255), (x + 226, 255), color=(50, 70, 100), width=3, arrow_size=9)

    draw_rounded_rect(draw, (140, 420, 1060, 505), 8, fill=(241, 248, 244), outline=(39, 174, 96), width=2)
    draw.text(
        (600, 462),
        "Key Upgrade Over Legacy 2023 Code: Scaling, SMOTE, and Feature Selection are strictly fitted inside the training split,\n"
        "eliminating test leakage while out-of-fold CV prevents memorized meta-learner overfitting.",
        fill=(20, 80, 45),
        font=get_font(12, True),
        anchor="mm",
        align="center",
    )

    img.save(DIAG_DIR / "figure_5_1_ml_pipeline.png", dpi=(300, 300))


def create_ui_monitor_snapshot(bench: dict):
    stack = next(m for m in bench["full_feature_models"] if m["name"] == "Stacking Ensemble")
    img = Image.new("RGB", (1200, 720), (15, 23, 42))
    draw = ImageDraw.Draw(img)

    draw.rectangle([(0, 0), (1200, 58)], fill=(30, 41, 59))
    draw.text((40, 18), "SENTINELIDS v2.0", fill=(34, 211, 238), font=get_font(19, True))
    draw.text((235, 22), "Hybrid Suricata Signature + ML Stacking & Zero-Day SOC", fill=(148, 163, 184), font=get_font(12, False))
    draw_rounded_rect(draw, (965, 14, 1160, 44), 14, fill=(16, 185, 129))
    draw.text((1062, 29), "● WS LIVE · IPS AUTO-DROP", fill=(255, 255, 255), font=get_font(10.5, True), anchor="mm")

    kpis = [
        ("STACKING ACCURACY", f"{stack['accuracy']*100:.2f}%", f"TPR {stack['tpr']*100:.2f}% · FPR {stack['fpr']*100:.2f}%", (34, 211, 238)),
        ("THREATS DETECTED", "18+", "Critical & High Severity Active", (245, 158, 11)),
        ("PACKETS INSPECTED", "14,820+", "Malicious Flows Dropped by IPS", (16, 185, 129)),
        ("IPS QUARANTINE", "Active", "Auto-Blocklist Enforced", (244, 63, 94)),
    ]
    for i, (kt, kv, ks, kc) in enumerate(kpis):
        kx = 45 + i * 285
        draw_rounded_rect(draw, (kx, 80, kx + 265, 175), 8, fill=(30, 41, 59), outline=(51, 65, 85), width=1)
        draw.text((kx + 16, 98), kt, fill=(148, 163, 184), font=get_font(9.5, True))
        draw.text((kx + 16, 124), kv, fill=kc, font=get_font(20, True))
        draw.text((kx + 16, 154), ks, fill=(203, 213, 225), font=get_font(10, False))

    # Traffic Telemetry Area Chart Panel
    draw_rounded_rect(draw, (45, 198, 760, 425), 8, fill=(30, 41, 59), outline=(51, 65, 85), width=1)
    draw.text((65, 214), "Real-Time Traffic & Intrusion Telemetry (/ws/telemetry)", fill=(241, 245, 249), font=get_font(13.5, True))
    draw.rectangle([(65, 245), (740, 405)], fill=(15, 23, 42))
    benign_pts = [(80, 320), (140, 305), (200, 315), (260, 295), (320, 310), (380, 288), (440, 302), (500, 290), (560, 300), (620, 285), (680, 296), (725, 290)]
    atk_pts = [(80, 385), (140, 380), (200, 355), (260, 382), (320, 340), (380, 378), (440, 330), (500, 375), (560, 365), (620, 320), (680, 372), (725, 368)]
    for j in range(len(benign_pts) - 1):
        draw.line([benign_pts[j], benign_pts[j + 1]], fill=(6, 182, 212), width=3)
        draw.line([atk_pts[j], atk_pts[j + 1]], fill=(244, 63, 94), width=3)
    draw.text((80, 255), "— Benign Flows    — Attack Flows (DoS / PortScan / WebAttack)", fill=(148, 163, 184), font=get_font(10, False))

    # Threat Vector Breakdown
    draw_rounded_rect(draw, (780, 198, 1155, 425), 8, fill=(30, 41, 59), outline=(51, 65, 85), width=1)
    draw.text((800, 214), "Attack Vector Breakdown", fill=(241, 245, 249), font=get_font(13.5, True))
    bars = [("DoS (SYN/XMAS)", 0.85, (244, 63, 94)), ("PortScan", 0.62, (245, 158, 11)), ("BruteForce", 0.45, (6, 182, 212)), ("WebAttack", 0.35, (168, 85, 247)), ("Botnet C2", 0.28, (16, 185, 129))]
    for idx, (lbl, frac, col) in enumerate(bars):
        by = 256 + idx * 32
        draw.text((800, by), lbl, fill=(203, 213, 225), font=get_font(11, False))
        draw_rounded_rect(draw, (935, by + 2, 1135, by + 16), 4, fill=(15, 23, 42))
        draw_rounded_rect(draw, (935, by + 2, 935 + int(200 * frac), by + 16), 4, fill=col)

    # Hybrid Alert Feed
    draw_rounded_rect(draw, (45, 445, 1155, 690), 8, fill=(30, 41, 59), outline=(51, 65, 85), width=1)
    draw.text((65, 462), "Hybrid Detection Feed (Suricata Signatures + Stacking ML + XAI Deviation)", fill=(241, 245, 249), font=get_font(13.5, True))
    rows = [
        ("CRITICAL", "DoS (XMAS Flood)", "45.155.205.91 -> 172.16.24.161:80", "SID 1000002: TCP XMAS Tree Flood", "DROPPED (IPS)", (244, 63, 94)),
        ("CRITICAL", "DoS (SYN Flood)", "185.220.101.34 -> 172.16.24.161:80", "SID 1000001: High-Rate TCP SYN Flood", "DROPPED (IPS)", (244, 63, 94)),
        ("HIGH", "BruteForce (SSH)", "103.82.19.12 -> 172.16.24.10:22", "SID 1000004: SSH Auth Flood", "ALERTED", (245, 158, 11)),
        ("MEDIUM", "PortScan", "91.132.147.202 -> 10.0.12.40:44122", "SID 1000003: Rapid TCP SYN Sweep", "ALERTED", (6, 182, 212)),
    ]
    for idx, (sev, cls, tup, sig, act, col) in enumerate(rows):
        ry = 502 + idx * 44
        draw_rounded_rect(draw, (65, ry, 1135, ry + 36), 5, fill=(15, 23, 42), outline=(51, 65, 85), width=1)
        draw.text((80, ry + 11), sev, fill=col, font=get_font(10.5, True))
        draw.text((175, ry + 11), cls, fill=(255, 255, 255), font=get_font(11, True))
        draw.text((345, ry + 11), tup, fill=(34, 211, 238), font=get_font(10.5, False))
        draw.text((640, ry + 11), sig, fill=(148, 163, 184), font=get_font(10.5, False))
        draw.text((1000, ry + 11), act, fill=col, font=get_font(10.5, True))

    img.save(DIAG_DIR / "figure_6_1_ui_monitor.png", dpi=(300, 300))


def create_real_benchmark_charts(bench: dict):
    # Figure 6.2: Full Features vs Top-90% Selected Features Model Comparison
    full_m = bench["full_feature_models"]
    fs_m = bench["selected_feature_models"]
    names = [m["name"].replace(" Ensemble", "") for m in full_m]
    full_acc = [m["accuracy"] * 100 for m in full_m]
    fs_acc = [m["accuracy"] * 100 for m in fs_m]
    full_f1 = [m["f1_macro"] * 100 for m in full_m]
    full_tpr = [m["tpr"] * 100 for m in full_m]

    x = np.arange(len(names))
    w = 0.21

    fig, ax = plt.subplots(figsize=(10.5, 5.2), dpi=300)
    b1 = ax.bar(x - 1.5 * w, full_acc, w, label="Accuracy (All 28 Features)", color="#0284c7")
    b2 = ax.bar(x - 0.5 * w, fs_acc, w, label="Accuracy (Top 90% - 18 Features)", color="#0d9488")
    b3 = ax.bar(x + 0.5 * w, full_f1, w, label="Macro F1 (All 28 Features)", color="#7c3aed")
    b4 = ax.bar(x + 1.5 * w, full_tpr, w, label="Detection Rate / TPR", color="#e11d48")

    ax.set_ylim(92, 100.8)
    ax.set_ylabel("Percentage (%)", fontweight="bold")
    ax.set_title("SentinelIDS Empirical Model Benchmarks (CICIDS2017 Stratified Test Set, n=1,920)", fontweight="bold", pad=12)
    ax.set_xticks(x)
    ax.set_xticklabels(names, fontweight="bold")
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    ax.legend(loc="lower right", frameon=True)

    for bars in (b1, b2):
        for bar in bars:
            h = bar.get_height()
            ax.annotate(f"{h:.2f}", xy=(bar.get_x() + bar.get_width() / 2, h), xytext=(0, 3), textcoords="offset points", ha="center", fontsize=7.5)

    plt.tight_layout()
    fig.savefig(DIAG_DIR / "figure_6_2_ml_benchmarks.png", dpi=300)
    plt.close(fig)

    # Figure 6.3: Stacking Confusion Matrix + Top Feature Importances
    stack = next(m for m in full_m if m["name"] == "Stacking Ensemble")
    cm = np.array(stack["confusion_matrix"])
    classes = bench["dataset"]["classes"]
    top_feats = bench["feature_importance"][:10][::-1]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.0, 5.2), dpi=300)
    im = ax1.imshow(cm, cmap="Blues")
    ax1.set_xticks(np.arange(len(classes)))
    ax1.set_yticks(np.arange(len(classes)))
    ax1.set_xticklabels(classes, rotation=35, ha="right", fontsize=8.5)
    ax1.set_yticklabels(classes, fontsize=8.5)
    ax1.set_xlabel("Predicted Class", fontweight="bold")
    ax1.set_ylabel("True Class", fontweight="bold")
    ax1.set_title("Stacking Ensemble Confusion Matrix (Acc: 99.53%, FPR: 0.00%)", fontweight="bold", fontsize=10.5)

    thresh = cm.max() / 2.0
    for i in range(cm.shape[0]):
        for j in range(cm.shape[1]):
            ax1.text(j, i, str(cm[i, j]), ha="center", va="center", color="white" if cm[i, j] > thresh else "black", fontsize=8.5, fontweight="bold")

    f_names = [f["feature"] for f in top_feats]
    f_vals = [f["importance"] for f in top_feats]
    ax2.barh(f_names, f_vals, color="#0ea5e9")
    ax2.set_xlabel("Mean Ensemble Importance Score", fontweight="bold")
    ax2.set_title("Top 10 Discriminative Network Flow Features", fontweight="bold", fontsize=10.5)
    ax2.grid(axis="x", linestyle="--", alpha=0.4)
    for idx, val in enumerate(f_vals):
        ax2.text(val + 0.002, idx, f"{val:.4f}", va="center", fontsize=8)

    plt.tight_layout()
    fig.savefig(DIAG_DIR / "figure_6_3_confusion_and_importance.png", dpi=300)
    plt.close(fig)


def create_suricata_and_flow_snapshot():
    img = Image.new("RGB", (1200, 620), (15, 23, 42))
    draw = ImageDraw.Draw(img)

    draw.rectangle([(0, 0), (1200, 52)], fill=(30, 41, 59))
    draw.text((40, 15), "SENTINELIDS  |  Suricata 7.x Rules, eve.json Telemetry & Flow XAI Inspector", fill=(241, 245, 249), font=get_font(17, True))

    # Left: Suricata Rules Panel
    draw_rounded_rect(draw, (45, 76, 585, 585), 8, fill=(30, 41, 59), outline=(51, 65, 85), width=1)
    draw.text((65, 94), "Active Suricata Custom Signatures (custom.rules)", fill=(34, 211, 238), font=get_font(13, True))
    rules = [
        ("ALERT", "SID:1000001", "SENTINEL DDoS: High-Rate TCP SYN Flood (hping3)", (6, 182, 212)),
        ("DROP", "SID:1000002", "SENTINEL IPS: TCP XMAS Tree Flood (RSAFPUXY)", (244, 63, 94)),
        ("ALERT", "SID:1000003", "SENTINEL RECON: Rapid TCP SYN Port Scan Sweep", (6, 182, 212)),
        ("ALERT", "SID:1000004", "SENTINEL BRUTEFORCE: SSH Authentication Flood", (245, 158, 11)),
        ("ALERT", "SID:1000005", "SENTINEL WEB: Potential SQL Injection Attempt", (168, 85, 247)),
        ("ALERT", "SID:1000007", "SENTINEL BOTNET: Suspicious Periodic C2 Beaconing", (16, 185, 129)),
    ]
    for i, (act, sid, msg, col) in enumerate(rules):
        ry = 134 + i * 70
        draw_rounded_rect(draw, (65, ry, 565, ry + 56), 6, fill=(15, 23, 42), outline=(51, 65, 85), width=1)
        draw.text((80, ry + 10), f"[{act}] {sid}", fill=col, font=get_font(11, True))
        draw.text((80, ry + 30), msg, fill=(226, 232, 240), font=get_font(10.5, False))

    # Right: Flow Inspector & Explainability Result
    draw_rounded_rect(draw, (615, 76, 1155, 585), 8, fill=(30, 41, 59), outline=(51, 65, 85), width=1)
    draw.text((635, 94), "Deep Flow Inspector & Base Learner Consensus", fill=(16, 185, 129), font=get_font(13, True))

    draw_rounded_rect(draw, (635, 134, 1135, 240), 6, fill=(15, 23, 42), outline=(244, 63, 94), width=2)
    draw.text((655, 150), "Verdict: DoS (Confidence: 99.84% | Anomaly Score: 0.74)", fill=(244, 63, 94), font=get_font(13.5, True))
    draw.text((655, 178), "Suricata SID 1000002 (DROP): TCP XMAS Tree Flood Detected", fill=(253, 164, 175), font=get_font(11, False))
    draw.text((655, 204), "Action: DROPPED (IPS) + Source IP Auto-Quarantined", fill=(148, 163, 184), font=get_font(11, False))

    draw.text((635, 265), "Base Learner Votes (Stacking Input):", fill=(226, 232, 240), font=get_font(12, True))
    votes = [("Decision Tree", "DoS"), ("Random Forest", "DoS"), ("Extra Trees", "DoS"), ("XGBoost", "DoS"), ("LightGBM", "DoS")]
    for i, (m, v) in enumerate(votes):
        vy = 295 + i * 26
        draw.text((655, vy), m, fill=(148, 163, 184), font=get_font(11, False))
        draw.text((900, vy), v, fill=(34, 211, 238), font=get_font(11, True))

    draw.text((635, 440), "Top Contributing Flow Features (Z-Deviation):", fill=(226, 232, 240), font=get_font(12, True))
    feats = [("SYN Flag Count", "12.0  (z=19.8)"), ("Total Fwd Packets", "240.0 (z=16.4)"), ("Bwd Packet Length Std", "540.0 (z=3.7)")]
    for i, (fn, fv) in enumerate(feats):
        fy = 470 + i * 28
        draw.text((655, fy), fn, fill=(148, 163, 184), font=get_font(11, False))
        draw.text((900, fy), fv, fill=(245, 158, 11), font=get_font(11, True))

    img.save(DIAG_DIR / "figure_6_4_suricata_flow.png", dpi=(300, 300))


def main():
    bench = json.loads(BENCHMARK_PATH.read_text(encoding="utf-8"))
    create_architecture()
    create_dfd_level0()
    create_dfd_level1()
    create_er_diagram()
    create_ml_pipeline_diagram()
    create_ui_monitor_snapshot(bench)
    create_real_benchmark_charts(bench)
    create_suricata_and_flow_snapshot()
    print(f"All SentinelIDS diagrams generated in: {DIAG_DIR}")


if __name__ == "__main__":
    main()
