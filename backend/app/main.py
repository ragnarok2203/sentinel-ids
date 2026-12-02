"""SentinelIDS FastAPI entrypoint with lifespan, CORS, and live WebSocket telemetry."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import router
from app.core.config import settings
from app.core.database import SessionLocal, init_db
from app.core.security import seed_default_users
from app.ml.pipeline import inference_engine
from app.services.stream_simulator import telemetry_manager
from app.suricata.engine import sync_rules_from_file


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    db = SessionLocal()
    try:
        seed_default_users(db)
        sync_rules_from_file(db)
    finally:
        db.close()

    inference_engine.ensure_loaded()
    telemetry_manager.start()
    yield
    telemetry_manager.stop()


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="Hybrid Suricata Signature + ML Stacking & Zero-Day Anomaly Intrusion Detection System",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(router)


@app.websocket("/ws/telemetry")
async def telemetry_ws(websocket: WebSocket):
    await telemetry_manager.connect(websocket)
    try:
        await websocket.send_json(
            {
                "type": "snapshot",
                "timeline": list(telemetry_manager.timeline),
                "ips_auto_block": telemetry_manager.ips_auto_block,
            }
        )
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        telemetry_manager.disconnect(websocket)
    except Exception:
        telemetry_manager.disconnect(websocket)
