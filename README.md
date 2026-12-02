# SentinelIDS v2.0 — Hybrid Suricata & ML Intrusion Detection Platform

A modernized, leak-free, full-stack **Network Intrusion Detection & Prevention System (IDS/IPS)** built from the GNDEC CSE Intrusion Detection System project specification and upgraded with a 2025/2026 production stack.

## Architecture & Upgrades Over Original Report
- **Leak-Free ML Pipeline (`scikit-learn` + `imbalanced-learn` + `XGBoost` + `LightGBM`):**
  - Fixes full-dataset scaling & feature-selection leakage by fitting `MinMaxScaler`, `SMOTE`, and Top-90% Feature Importance selection strictly on the stratified training split.
  - Replaces in-sample stacking leakage with 3-fold out-of-fold `StackingClassifier` (Decision Tree + Random Forest + Extra Trees + XGBoost + LightGBM -> Logistic Regression meta-learner).
  - Adds **Isolation Forest** unsupervised zero-day anomaly scoring + per-flow feature deviation explanations.
- **Hybrid Suricata 7.x Engine (`suricata/rules/custom.rules`):**
  - Evaluates custom DDoS SYN Flood (`hping3 -S`), XMAS Flood (`RSAFPUXY`), PortScan, SSH BruteForce, Web SQLi/XSS, and Botnet C2 rules alongside ML predictions, writing structured `eve.json` NDJSON events.
- **Real-Time FastAPI + WebSocket + SQLite Backend (`backend/`):**
  - Streams live telemetry over `/ws/telemetry`, persists alerts and IPS-quarantined IPs in SQLite via SQLAlchemy 2.0, and supports batch CICIDS2017 CSV analysis.
- **Dark-Mode Cyber SOC Dashboard (`frontend/`):**
  - Built with React 19, TypeScript, Vite, Tailwind CSS v4, and Recharts.

## Quick Start (Local)
### 1. Backend
```bash
cd backend
.venv\Scripts\uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```
### 2. Frontend
```bash
cd frontend
npm run dev
```
Open `http://localhost:5173`.
