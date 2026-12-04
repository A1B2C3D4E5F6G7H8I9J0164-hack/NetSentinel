"""FastAPI REST + WebSocket server for NetSentinel with security & replay hardening."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import (
    Depends,
    FastAPI,
    Header,
    HTTPException,
    Request,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from netsentinel.config import settings

from .engine_service import NetSentinelService
from .schemas import BlockIPRequest, LaunchAttackRequest, UnblockIPRequest


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        return json.dumps(
            {
                "ts": self.formatTime(record, self.datefmt),
                "level": record.levelname,
                "logger": record.name,
                "msg": record.getMessage(),
            }
        )


handler = logging.StreamHandler()
handler.setFormatter(JsonFormatter())
logging.basicConfig(level=logging.INFO, handlers=[handler], force=True)

ARTIFACTS_DIR = Path(__file__).resolve().parents[2] / "ml_artifacts"
service = NetSentinelService(artifacts_dir=ARTIFACTS_DIR)

# In-memory sliding-window rate limiter per client IP
_rate_buckets: dict[str, deque[float]] = defaultdict(deque)


@asynccontextmanager
async def lifespan(app: FastAPI):
    loop = asyncio.get_running_loop()
    service.attach_loop(loop)
    service.start()
    yield
    service.stop()


app = FastAPI(title="NetSentinel API", version="1.1.0", lifespan=lifespan)

allowed_origins = [o.strip() for o in settings.cors_origins.split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins or ["http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization", "X-API-Key"],
)


@app.middleware("http")
async def rate_limit_middleware(request: Request, call_next):
    if request.url.path in ("/healthz", "/readyz", "/health"):
        return await call_next(request)
    client_ip = request.client.host if request.client else "unknown"
    now = time.time()
    dq = _rate_buckets[client_ip]
    while dq and dq[0] < now - 60.0:
        dq.popleft()
    if len(dq) >= settings.rate_limit_rpm:
        return JSONResponse(status_code=429, content={"detail": "Rate limit exceeded"})
    dq.append(now)
    return await call_next(request)


def require_local_write_access(x_api_key: str | None = Header(default=None)) -> None:
    if settings.public_demo_mode:
        raise HTTPException(
            status_code=403,
            detail="Available when running locally. Disabled in public replay demo.",
        )
    if settings.api_write_key and x_api_key != settings.api_write_key:
        raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key")


@app.get("/healthz")
@app.get("/health")
def healthz() -> dict:
    return {
        "status": "ok",
        "mode": "replay" if (settings.replay_mode or settings.public_demo_mode) else "live",
        "firewall_backend": service.mitigation.backend.name,
    }


@app.get("/readyz")
def readyz() -> dict:
    has_models = bool(service.ml_detector.metrics)
    if not has_models:
        raise HTTPException(status_code=503, detail="ML artifacts not loaded")
    return {"status": "ready", "models_loaded": True}


@app.get("/api/config")
def get_config() -> dict:
    return {
        "public_demo_mode": settings.public_demo_mode,
        "replay_mode": settings.replay_mode or settings.public_demo_mode,
        "interface": "pcap-replay" if (settings.replay_mode or settings.public_demo_mode) else settings.capture_interface,
        "firewall_backend": service.mitigation.backend.name,
    }


@app.get("/api/stats")
def get_stats() -> dict:
    return service.get_stats()


@app.get("/api/trace")
def get_trace(limit: int = 20) -> list[dict]:
    return list(service.trace_rows)[:limit]


@app.get("/api/alerts")
def get_alerts(limit: int = 50) -> list[dict]:
    return list(service.alerts)[:limit]


@app.get("/api/flows")
def get_flows(limit: int = 50) -> list[dict]:
    return [f.to_dict() for f in service.flow_tracker.active_flows(limit=limit)]


@app.get("/api/topology")
def get_topology() -> dict:
    return service.get_topology()


@app.get("/api/blocked")
def get_blocked() -> list[dict]:
    return [e.to_dict() for e in service.mitigation.list_blocked()]


@app.post("/api/block", dependencies=[Depends(require_local_write_access)])
async def block_ip(req: BlockIPRequest) -> dict:
    try:
        entry = service.mitigation.block_ip(
            ip=req.ip,
            reason=req.reason,
            ttl_seconds=req.ttl_seconds,
            manual=True,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if entry is None:
        raise HTTPException(status_code=400, detail="IP is protected or could not be blocked")

    data = entry.to_dict()
    await service.supabase.upsert_blocked_ip(data)
    return data


@app.post("/api/unblock", dependencies=[Depends(require_local_write_access)])
async def unblock_ip(req: UnblockIPRequest) -> dict:
    try:
        removed = service.mitigation.unblock_ip(req.ip)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    await service.supabase.mark_unblocked(req.ip)
    return {"ip": req.ip, "unblocked": removed}


@app.post("/api/attacks/launch", dependencies=[Depends(require_local_write_access)])
async def launch_attack(req: LaunchAttackRequest) -> dict:
    return await service.launch_attack(
        attack_type=req.attack_type,
        target_ip=req.target_ip,
        duration_sec=req.duration_sec,
        triggered_by=req.triggered_by,
    )


@app.get("/api/model/metrics")
def get_model_metrics() -> dict:
    return service.ml_detector.metrics


@app.get("/api/benchmarks")
def get_benchmarks() -> dict:
    return service.get_benchmarks()


@app.websocket("/ws/live")
async def websocket_live(websocket: WebSocket) -> None:
    await websocket.accept()
    try:
        while True:
            payload = {
                "stats": service.get_stats(),
                "topology": service.get_topology(),
                "alerts": list(service.alerts)[:15],
                "blocked": [e.to_dict() for e in service.mitigation.list_blocked()],
                "trace": list(service.trace_rows)[:12],
                "block_events": list(service.block_events)[:10],
            }
            await websocket.send_json(payload)
            await asyncio.sleep(0.5)
    except (WebSocketDisconnect, RuntimeError, OSError):
        return
