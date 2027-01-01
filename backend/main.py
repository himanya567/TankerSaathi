"""FastAPI server for TankerSaathi (no login, auto-docs at /docs, static UI at /)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

from . import db, engine

ROOT_DIR = Path(__file__).resolve().parent.parent

app = FastAPI(
    title="TankerSaathi API",
    description="Python FastAPI + SQLite backend for TankerSaathi (no login, hackathon demo mode).",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


def _conn():
    conn = db.get_conn()
    db.init_schema(conn)
    engine.ensure_seeded(conn)
    return conn


# -------------------------------------------------------------------------
# Request schemas
# -------------------------------------------------------------------------
class SimTickReq(BaseModel):
    mins: int = Field(default=30, ge=1, le=180)


class DispatchReq(BaseModel):
    zoneId: str


class IvrReportReq(BaseModel):
    phone: str
    key: str
    zoneId: str = "Z1"
    lang: str = "en"


class VerifyDeliveryReq(BaseModel):
    deliveryId: str | None = None
    code: str = ""
    phone: str = ""
    zoneId: str = "Z1"
    backupOverride: bool = False


class RoadCycleReq(BaseModel):
    a: str
    b: str


class OverrideZoneReq(BaseModel):
    status: str


class FlagDecisionReq(BaseModel):
    decision: str


class ProvisionalDecisionReq(BaseModel):
    approve: bool


class JalActionReq(BaseModel):
    action: str
    nodeId: str | None = None
    zoneId: str | None = None


# -------------------------------------------------------------------------
# API Endpoints
# -------------------------------------------------------------------------
@app.get("/api/health")
def health() -> dict[str, Any]:
    conn = _conn()
    try:
        entries = conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
        return {"status": "ok", "mode": "fastapi-sqlite", "db": str(db.get_db_path()), "entries": entries}
    finally:
        conn.close()


@app.get("/api/state")
def get_state() -> dict[str, Any]:
    conn = _conn()
    try:
        return {"ok": True, "state": engine.get_full_state(conn)}
    finally:
        conn.close()


@app.post("/api/reset")
def reset() -> dict[str, Any]:
    conn = _conn()
    try:
        st = engine.reset_db(conn)
        return {"ok": True, "message": "Database reset with a fresh genesis SHA-256 chain.", "level": "ok", "state": st}
    finally:
        conn.close()


@app.post("/api/heatwave")
def heatwave() -> dict[str, Any]:
    conn = _conn()
    try:
        return engine.toggle_heatwave(conn)
    finally:
        conn.close()


@app.post("/api/sim/tick")
def sim_tick(req: SimTickReq) -> dict[str, Any]:
    conn = _conn()
    try:
        return engine.simulate_clock(conn, req.mins)
    finally:
        conn.close()


@app.post("/api/tankers/step")
def tankers_step() -> dict[str, Any]:
    conn = _conn()
    try:
        return engine.step_tankers(conn)
    finally:
        conn.close()


@app.post("/api/tankers/dispatch")
def dispatch(req: DispatchReq) -> dict[str, Any]:
    conn = _conn()
    try:
        return engine.dispatch_tanker(conn, req.zoneId)
    finally:
        conn.close()


@app.post("/api/tankers/dispatch-top")
def dispatch_top() -> dict[str, Any]:
    conn = _conn()
    try:
        return engine.dispatch_top_urgent(conn)
    finally:
        conn.close()


@app.post("/api/tankers/{tanker_id}/refill")
def refill(tanker_id: str) -> dict[str, Any]:
    conn = _conn()
    try:
        return engine.refill_tanker(conn, tanker_id)
    finally:
        conn.close()


@app.post("/api/tankers/{tanker_id}/ghost-claim")
def ghost_claim(tanker_id: str) -> dict[str, Any]:
    conn = _conn()
    try:
        return engine.ghost_claim(conn, tanker_id)
    finally:
        conn.close()


@app.post("/api/ivr/report")
def ivr_report(req: IvrReportReq) -> dict[str, Any]:
    conn = _conn()
    try:
        return engine.ivr_report(conn, req.phone, req.key, req.zoneId, req.lang)
    finally:
        conn.close()


@app.post("/api/webhooks/ivr")
async def ivr_webhook(request: Request) -> dict[str, Any]:
    """Twilio / Exotel-friendly webhook accepting JSON or form-encoded payloads."""
    ctype = request.headers.get("content-type", "")
    if "application/json" in ctype:
        body = await request.json()
        phone = str(body.get("From") or body.get("phone") or "")
        digits = str(body.get("Digits") or body.get("key") or "")
        zone_id = str(body.get("zoneId") or "Z1")
    else:
        form = await request.form()
        phone = str(form.get("From") or form.get("phone") or "")
        digits = str(form.get("Digits") or form.get("key") or "")
        zone_id = str(form.get("zoneId") or "Z1")

    conn = _conn()
    try:
        if digits == "3":
            return engine.verify_delivery(conn, phone=phone, zone_id=zone_id, code="")
        return engine.ivr_report(conn, phone=phone, key=digits, zone_id=zone_id)
    finally:
        conn.close()


@app.post("/api/deliveries/verify")
def verify_delivery(req: VerifyDeliveryReq) -> dict[str, Any]:
    conn = _conn()
    try:
        return engine.verify_delivery(
            conn,
            delivery_id=req.deliveryId,
            code=req.code,
            phone=req.phone,
            zone_id=req.zoneId,
            backup_override=req.backupOverride,
        )
    finally:
        conn.close()


@app.post("/api/zones/{zone_id}/override")
def override_zone(zone_id: str, req: OverrideZoneReq) -> dict[str, Any]:
    conn = _conn()
    try:
        return engine.override_zone(conn, zone_id, req.status)
    finally:
        conn.close()


@app.post("/api/roads/cycle")
def cycle_road(req: RoadCycleReq) -> dict[str, Any]:
    conn = _conn()
    try:
        return engine.cycle_road(conn, req.a, req.b)
    finally:
        conn.close()


@app.post("/api/alerts/ghost/{alert_id}/resolve")
def resolve_ghost(alert_id: str) -> dict[str, Any]:
    conn = _conn()
    try:
        return engine.resolve_ghost(conn, alert_id)
    finally:
        conn.close()


@app.post("/api/alerts/flag/{flag_id}")
def handle_flag(flag_id: str, req: FlagDecisionReq) -> dict[str, Any]:
    conn = _conn()
    try:
        return engine.handle_flag(conn, flag_id, req.decision)
    finally:
        conn.close()


@app.post("/api/alerts/provisional/{prov_id}")
def handle_provisional(prov_id: str, req: ProvisionalDecisionReq) -> dict[str, Any]:
    conn = _conn()
    try:
        return engine.handle_provisional(conn, prov_id, req.approve)
    finally:
        conn.close()


@app.get("/api/audit/verify")
def audit_verify() -> dict[str, Any]:
    conn = _conn()
    try:
        return engine.verify_audit(conn)
    finally:
        conn.close()


@app.post("/api/audit/tamper")
def audit_tamper() -> dict[str, Any]:
    conn = _conn()
    try:
        return engine.tamper_audit(conn)
    finally:
        conn.close()


@app.post("/api/audit/restore")
def audit_restore() -> dict[str, Any]:
    conn = _conn()
    try:
        return engine.restore_audit(conn)
    finally:
        conn.close()


@app.get("/api/benchmark/{scenario}")
def benchmark(scenario: str) -> dict[str, Any]:
    return engine.run_benchmark(scenario)


@app.post("/api/jal")
def jal_action(req: JalActionReq) -> dict[str, Any]:
    conn = _conn()
    try:
        return engine.update_jal(conn, req.action, node_id=req.nodeId, zone_id=req.zoneId)
    finally:
        conn.close()


@app.post("/api/demo/leak-spike")
def demo_leak_spike() -> dict[str, Any]:
    conn = _conn()
    try:
        sim_min = int(engine._get_meta(conn, "simMin", 0))
        conn.execute(
            "UPDATE zones SET status='ok', lastDeliveryMin=?, lastDeliveredL=10000 WHERE id='Z8'",
            (sim_min - 25,),
        )
        conn.commit()
        return engine.ivr_report(conn, "+91 98801-8801", "1", "Z8")
    finally:
        conn.close()


# -------------------------------------------------------------------------
# Serve static frontend files cleanly at http://127.0.0.1:8000/
# -------------------------------------------------------------------------
@app.get("/")
def serve_index() -> FileResponse:
    return FileResponse(ROOT_DIR / "index.html")


@app.get("/styles.css")
def serve_css() -> FileResponse:
    return FileResponse(ROOT_DIR / "styles.css", media_type="text/css")


@app.get("/app.js")
def serve_js() -> FileResponse:
    return FileResponse(ROOT_DIR / "app.js", media_type="application/javascript")


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    return JSONResponse(status_code=500, content={"ok": False, "message": str(exc)})
