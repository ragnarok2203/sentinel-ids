"""CICIDS2017-compatible flow feature schema and benchmark dataset generator."""

from __future__ import annotations

import numpy as np
import pandas as pd

ATTACK_CLASSES = [
    "BENIGN",
    "DoS",
    "PortScan",
    "BruteForce",
    "WebAttack",
    "Bot",
    "Infiltration",
]

# Canonical CICIDS2017 flow features (includes all top features identified in the report)
FEATURE_COLUMNS = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Mean",
    "Bwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Bwd Packet Length Std",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Fwd Header Length",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Packet Length Std",
    "Average Packet Size",
    "Avg Bwd Segment Size",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
]

CLASS_COUNTS = {
    "BENIGN": 4200,
    "DoS": 2600,
    "PortScan": 1200,
    "BruteForce": 650,
    "WebAttack": 420,
    "Bot": 350,
    "Infiltration": 180,
}


def generate_cicids2017_benchmark(seed: int = 42, scale: float = 1.0) -> pd.DataFrame:
    """Generate a realistic CICIDS2017-schema multi-class dataset with realistic overlap and imbalance."""
    rng = np.random.default_rng(seed)
    frames: list[pd.DataFrame] = []

    for label, base_n in CLASS_COUNTS.items():
        n = max(40, int(base_n * scale))
        data: dict[str, np.ndarray] = {}

        if label == "BENIGN":
            dst_ports = rng.choice([80, 443, 53, 22, 8080, 3306], size=n, p=[0.3, 0.45, 0.12, 0.05, 0.05, 0.03])
            flow_dur = rng.gamma(shape=2.2, scale=180_000, size=n)
            fwd_pkts = rng.integers(3, 40, size=n)
            bwd_pkts = rng.integers(2, 45, size=n)
            fwd_len_mean = rng.normal(180, 75, size=n).clip(20, 1200)
            bwd_len_mean = rng.normal(420, 180, size=n).clip(20, 1460)
            bwd_len_min = rng.normal(48, 28, size=n).clip(0, 300)
            bwd_len_std = rng.normal(190, 95, size=n).clip(0, 650)
            syn = rng.binomial(1, 0.65, size=n)
            fin = rng.binomial(1, 0.45, size=n)
            rst = rng.binomial(1, 0.05, size=n)
            psh = rng.binomial(1, 0.55, size=n)
            ack = rng.binomial(1, 0.90, size=n)
            urg = np.zeros(n)
            win_fwd = rng.choice([8192, 29200, 64240, 65535], size=n)
            win_bwd = rng.choice([8192, 29200, 64240, 65535], size=n)

        elif label == "DoS":
            dst_ports = rng.choice([80, 443, 8080], size=n, p=[0.65, 0.25, 0.10])
            flow_dur = rng.gamma(shape=1.4, scale=85_000, size=n)
            fwd_pkts = rng.integers(45, 450, size=n)
            bwd_pkts = rng.integers(0, 18, size=n)
            fwd_len_mean = rng.normal(64, 24, size=n).clip(40, 400)
            bwd_len_mean = rng.normal(860, 260, size=n).clip(0, 1500)
            bwd_len_min = rng.normal(6, 12, size=n).clip(0, 80)
            bwd_len_std = rng.normal(520, 140, size=n).clip(10, 900)
            syn = rng.integers(1, 15, size=n)
            fin = rng.binomial(1, 0.25, size=n)
            rst = rng.binomial(1, 0.20, size=n)
            psh = rng.binomial(1, 0.20, size=n)
            ack = rng.binomial(1, 0.45, size=n)
            urg = rng.binomial(1, 0.12, size=n)
            win_fwd = rng.choice([512, 1024, 4096, 29200], size=n)
            win_bwd = rng.choice([0, 512, 1024, 29200], size=n)

        elif label == "PortScan":
            dst_ports = rng.integers(1, 65535, size=n)
            flow_dur = rng.gamma(shape=1.1, scale=2_500, size=n)
            fwd_pkts = rng.integers(1, 4, size=n)
            bwd_pkts = rng.integers(0, 2, size=n)
            fwd_len_mean = rng.normal(44, 12, size=n).clip(20, 120)
            bwd_len_mean = rng.normal(42, 16, size=n).clip(0, 120)
            bwd_len_min = rng.normal(24, 10, size=n).clip(0, 64)
            bwd_len_std = rng.normal(14, 12, size=n).clip(0, 80)
            syn = rng.binomial(1, 0.92, size=n)
            fin = rng.binomial(1, 0.15, size=n)
            rst = rng.binomial(1, 0.72, size=n)
            psh = rng.binomial(1, 0.05, size=n)
            ack = rng.binomial(1, 0.20, size=n)
            urg = rng.binomial(1, 0.08, size=n)
            win_fwd = rng.choice([1024, 2048, 4096], size=n)
            win_bwd = rng.choice([0, 1024], size=n)

        elif label == "BruteForce":
            dst_ports = rng.choice([22, 21, 3389, 80], size=n, p=[0.55, 0.25, 0.10, 0.10])
            flow_dur = rng.gamma(shape=2.0, scale=420_000, size=n)
            fwd_pkts = rng.integers(12, 55, size=n)
            bwd_pkts = rng.integers(10, 48, size=n)
            fwd_len_mean = rng.normal(135, 35, size=n).clip(40, 420)
            bwd_len_mean = rng.normal(160, 45, size=n).clip(40, 480)
            bwd_len_min = rng.normal(32, 12, size=n).clip(0, 90)
            bwd_len_std = rng.normal(88, 30, size=n).clip(5, 240)
            syn = rng.binomial(1, 0.80, size=n)
            fin = rng.binomial(1, 0.65, size=n)
            rst = rng.binomial(1, 0.30, size=n)
            psh = rng.binomial(1, 0.88, size=n)
            ack = rng.binomial(1, 0.95, size=n)
            urg = np.zeros(n)
            win_fwd = rng.choice([14600, 29200, 64240], size=n)
            win_bwd = rng.choice([14600, 29200, 65535], size=n)

        elif label == "WebAttack":
            dst_ports = rng.choice([80, 443, 8080], size=n, p=[0.6, 0.3, 0.1])
            flow_dur = rng.gamma(shape=2.5, scale=650_000, size=n)
            fwd_pkts = rng.integers(8, 32, size=n)
            bwd_pkts = rng.integers(6, 26, size=n)
            fwd_len_mean = rng.normal(340, 110, size=n).clip(80, 950)
            bwd_len_mean = rng.normal(520, 160, size=n).clip(80, 1400)
            bwd_len_min = rng.normal(64, 24, size=n).clip(0, 200)
            bwd_len_std = rng.normal(280, 85, size=n).clip(15, 650)
            syn = rng.binomial(1, 0.70, size=n)
            fin = rng.binomial(1, 0.50, size=n)
            rst = rng.binomial(1, 0.10, size=n)
            psh = rng.binomial(1, 0.92, size=n)
            ack = rng.binomial(1, 0.95, size=n)
            urg = np.zeros(n)
            win_fwd = rng.choice([29200, 64240], size=n)
            win_bwd = rng.choice([29200, 65535], size=n)

        elif label == "Bot":
            dst_ports = rng.choice([8080, 443, 6667, 53], size=n, p=[0.45, 0.30, 0.15, 0.10])
            flow_dur = rng.gamma(shape=1.8, scale=120_000, size=n)
            fwd_pkts = rng.integers(4, 16, size=n)
            bwd_pkts = rng.integers(3, 14, size=n)
            fwd_len_mean = rng.normal(92, 22, size=n).clip(32, 240)
            bwd_len_mean = rng.normal(118, 36, size=n).clip(32, 320)
            bwd_len_min = rng.normal(40, 12, size=n).clip(10, 90)
            bwd_len_std = rng.normal(46, 18, size=n).clip(0, 150)
            syn = rng.binomial(1, 0.75, size=n)
            fin = rng.binomial(1, 0.70, size=n)
            rst = rng.binomial(1, 0.08, size=n)
            psh = rng.binomial(1, 0.78, size=n)
            ack = rng.binomial(1, 0.88, size=n)
            urg = np.zeros(n)
            win_fwd = rng.choice([8192, 16384], size=n)
            win_bwd = rng.choice([8192, 29200], size=n)

        else:  # Infiltration (rare, stealthy, overlaps slightly with BENIGN & WebAttack)
            dst_ports = rng.choice([4444, 443, 8443, 53], size=n, p=[0.45, 0.30, 0.15, 0.10])
            flow_dur = rng.gamma(shape=3.0, scale=1_400_000, size=n)
            fwd_pkts = rng.integers(25, 160, size=n)
            bwd_pkts = rng.integers(18, 130, size=n)
            fwd_len_mean = rng.normal(280, 90, size=n).clip(60, 1100)
            bwd_len_mean = rng.normal(220, 85, size=n).clip(40, 900)
            bwd_len_min = rng.normal(18, 10, size=n).clip(0, 60)
            bwd_len_std = rng.normal(145, 55, size=n).clip(10, 420)
            syn = rng.binomial(1, 0.60, size=n)
            fin = rng.binomial(1, 0.35, size=n)
            rst = rng.binomial(1, 0.15, size=n)
            psh = rng.binomial(1, 0.85, size=n)
            ack = rng.binomial(1, 0.92, size=n)
            urg = rng.binomial(1, 0.18, size=n)
            win_fwd = rng.choice([4096, 8192, 65535], size=n)
            win_bwd = rng.choice([4096, 8192, 65535], size=n)

        dur_sec = np.maximum(flow_dur / 1_000_000.0, 0.0005)
        tot_fwd_len = fwd_pkts * fwd_len_mean
        tot_bwd_len = bwd_pkts * bwd_len_mean
        tot_pkts = fwd_pkts + bwd_pkts
        tot_bytes = tot_fwd_len + tot_bwd_len

        data["Destination Port"] = dst_ports.astype(float)
        data["Flow Duration"] = flow_dur.astype(float)
        data["Total Fwd Packets"] = fwd_pkts.astype(float)
        data["Total Backward Packets"] = bwd_pkts.astype(float)
        data["Total Length of Fwd Packets"] = tot_fwd_len.astype(float)
        data["Total Length of Bwd Packets"] = tot_bwd_len.astype(float)
        data["Fwd Packet Length Max"] = (fwd_len_mean * rng.uniform(1.1, 2.2, size=n)).clip(40, 1500)
        data["Fwd Packet Length Mean"] = fwd_len_mean
        data["Bwd Packet Length Min"] = bwd_len_min
        data["Bwd Packet Length Mean"] = bwd_len_mean
        data["Bwd Packet Length Std"] = bwd_len_std
        data["Flow Bytes/s"] = tot_bytes / dur_sec
        data["Flow Packets/s"] = tot_pkts / dur_sec
        data["Flow IAT Mean"] = flow_dur / np.maximum(tot_pkts - 1, 1)
        data["Fwd Header Length"] = fwd_pkts * rng.choice([20, 32, 40], size=n)
        data["Fwd Packets/s"] = fwd_pkts / dur_sec
        data["Bwd Packets/s"] = bwd_pkts / dur_sec
        data["Packet Length Std"] = (bwd_len_std * 0.78 + rng.normal(25, 10, size=n)).clip(0, 900)
        data["Average Packet Size"] = tot_bytes / np.maximum(tot_pkts, 1)
        data["Avg Bwd Segment Size"] = bwd_len_mean * rng.uniform(0.95, 1.05, size=n)
        data["FIN Flag Count"] = fin.astype(float)
        data["SYN Flag Count"] = syn.astype(float)
        data["RST Flag Count"] = rst.astype(float)
        data["PSH Flag Count"] = psh.astype(float)
        data["ACK Flag Count"] = ack.astype(float)
        data["URG Flag Count"] = urg.astype(float)
        data["Init_Win_bytes_forward"] = win_fwd.astype(float)
        data["Init_Win_bytes_backward"] = win_bwd.astype(float)
        data["Label"] = np.array([label] * n)

        frames.append(pd.DataFrame(data))

    df = pd.concat(frames, ignore_index=True).sample(frac=1.0, random_state=seed).reset_index(drop=True)
    return df


def normalize_uploaded_dataframe(df: pd.DataFrame) -> tuple[pd.DataFrame, pd.Series | None]:
    """Align any CICIDS2017 CSV (with or without leading column whitespace) to canonical FEATURE_COLUMNS."""
    cleaned = df.copy()
    cleaned.columns = [str(c).strip() for c in cleaned.columns]

    label_series = None
    for candidate in ("Label", "label", "Attack", "attack_cat"):
        if candidate in cleaned.columns:
            label_series = cleaned[candidate].astype(str).str.strip()
            break

    aligned = pd.DataFrame(index=cleaned.index)
    for col in FEATURE_COLUMNS:
        if col in cleaned.columns:
            aligned[col] = pd.to_numeric(cleaned[col], errors="coerce")
        else:
            aligned[col] = 0.0

    aligned = aligned.replace([np.inf, -np.inf], np.nan).fillna(0.0)
    return aligned, label_series
