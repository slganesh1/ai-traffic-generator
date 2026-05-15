import asyncio
import csv
import io
import json
import os
import sys
import threading
import time as _time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from orchestrator.controller import run as run_ai, run_direct, session_mgr
from orchestrator.logger import get_logs, clear_logs
from orchestrator.metrics import get_metrics, reset as reset_metrics
from orchestrator.capture import get_captures, clear as clear_captures
from orchestrator.kpi import kpi
from db.database import (
    start_run, end_run, save_captures,
    get_runs, get_run_detail, delete_run, get_run_stats,
    save_profile, get_profiles, delete_profile, use_profile,
)

app = FastAPI(title="AI Telecom Traffic Generator")
app.add_middleware(CORSMiddleware, allow_origins=["*"],
                   allow_methods=["*"], allow_headers=["*"])

# ── Shared run state ──────────────────────────────────────────────────────────
_lock       = threading.Lock()
_state      = {"running": False, "error": None,
               "last_scenario": "—", "last_protocol": "—"}
_stop_event = threading.Event()
_run_id: int | None = None   # current DB run ID


def _get():
    with _lock:
        return dict(_state)

def _set(**kw):
    with _lock:
        _state.update(kw)


# ── WebSocket push ────────────────────────────────────────────────────────────
@app.websocket("/ws")
async def ws_endpoint(ws: WebSocket):
    await ws.accept()
    try:
        while True:
            s = _get()
            m = get_metrics()
            await ws.send_json({
                "type":          "update",
                "running":       s["running"],
                "error":         s["error"],
                "last_scenario": s["last_scenario"],
                "last_protocol": s["last_protocol"],
                "run_id":        _run_id,
                "metrics":       m,
                "kpis":          kpi.get_kpis(),
                "logs":          get_logs()[-150:],
                "captures":      get_captures(80),
                "sessions": {
                    "active":  list(session_mgr.get_all_sessions().values()),
                    "history": session_mgr.get_history(),
                    "summary": session_mgr.summary(),
                },
            })
            await asyncio.sleep(0.35)
    except (WebSocketDisconnect, Exception):
        pass


# ── Run ───────────────────────────────────────────────────────────────────────
class RunRequest(BaseModel):
    use_ai:        bool  = False
    scenario:      str   = ""
    provider:      str   = "ollama"
    data:          dict  = {}
    run_name:      str   = ""
    openai_key:    str   = ""
    anthropic_key: str   = ""
    ollama_url:    str   = ""
    ollama_model:  str   = ""


@app.post("/api/run")
async def api_run(req: RunRequest):
    global _run_id

    # Atomic check-and-set
    with _lock:
        if _state["running"]:
            return {"error": "Already running"}
        _state["running"] = True
        _state["error"]   = None

    if req.openai_key:    os.environ["OPENAI_API_KEY"]    = req.openai_key
    if req.anthropic_key: os.environ["ANTHROPIC_API_KEY"] = req.anthropic_key
    if req.ollama_url:    os.environ["OLLAMA_URL"]        = req.ollama_url
    if req.ollama_model:  os.environ["OLLAMA_MODEL"]      = req.ollama_model

    _stop_event.clear()
    clear_logs()
    reset_metrics()
    clear_captures()
    kpi.reset()

    proto = req.data.get("protocol", req.scenario[:20] if req.use_ai else "Direct")
    label = req.scenario[:40] if req.use_ai else req.data.get("name", proto)
    name  = req.run_name or label or proto
    _set(last_scenario=label, last_protocol=proto)

    # Create DB run record
    _run_id = start_run(
        name=name,
        protocol=proto,
        target=req.data.get("target", "—"),
        mode=req.data.get("mode", "scenario"),
        config=req.data if not req.use_ai else {"scenario": req.scenario, "provider": req.provider},
    )

    def _worker():
        global _run_id
        t0 = _time.time()
        status = "passed"
        try:
            if req.use_ai:
                run_ai(req.scenario, req.provider)
            else:
                run_direct(req.data)
        except Exception as e:
            _set(error=str(e))
            status = "failed"
        finally:
            elapsed = round(_time.time() - t0, 2)
            m = get_metrics()
            if _run_id:
                end_run(_run_id,
                        packets_sent  = m["packets_sent"],
                        scenarios_run = m["scenarios_run"],
                        errors        = m["errors"],
                        peak_pps      = m.get("peak_pps", m["current_pps"]),
                        duration      = elapsed,
                        status        = status)
                save_captures(_run_id, get_captures(200))
            _set(running=False)

    threading.Thread(target=_worker, daemon=True).start()
    return {"status": "started", "run_id": _run_id}


@app.post("/api/stop")
async def api_stop():
    _stop_event.set()
    _set(running=False)
    return {"status": "stopped"}


@app.post("/api/clear")
async def api_clear():
    clear_logs()
    reset_metrics()
    clear_captures()
    kpi.reset()
    _set(error=None, last_scenario="—", last_protocol="—")
    return {"status": "ok"}


# ── Keys ──────────────────────────────────────────────────────────────────────
@app.post("/api/keys")
async def api_keys(body: dict):
    if body.get("openai"):        os.environ["OPENAI_API_KEY"]    = body["openai"]
    if body.get("anthropic"):     os.environ["ANTHROPIC_API_KEY"] = body["anthropic"]
    if body.get("ollama_url"):    os.environ["OLLAMA_URL"]        = body["ollama_url"]
    if body.get("ollama_model"):  os.environ["OLLAMA_MODEL"]      = body["ollama_model"]
    return {"status": "ok"}


# ── Engine status ─────────────────────────────────────────────────────────────
@app.get("/api/engines")
async def api_engines():
    import shutil, urllib.request
    def _scapy():
        try:
            from scapy.all import IP  # noqa
            return True
        except Exception:
            return False
    def _ollama():
        try:
            urllib.request.urlopen(
                os.environ.get("OLLAMA_URL","http://localhost:11434") + "/api/tags",
                timeout=2)
            return True
        except Exception:
            return False
    def _go():
        try:
            from engines.go_engine.runner import go_available, binary_available
            if not go_available():
                return False
            # Report whether binaries are pre-compiled (fast) or need go run (slow)
            return {
                "compiler": True,
                "gtp_bin":  binary_available("gtp"),
                "sip_bin":  binary_available("sip"),
            }
        except Exception:
            return False
    return {
        "socket":   True,
        "scapy":    _scapy(),
        "ueransim": shutil.which("nr-ue") is not None,
        "go":       _go(),
        "ollama":   _ollama(),
    }


# ── Test Run history ──────────────────────────────────────────────────────────
@app.get("/api/runs")
async def api_runs():
    return {"runs": get_runs(200), "stats": get_run_stats()}


@app.get("/api/runs/{run_id}")
async def api_run_detail(run_id: int):
    detail = get_run_detail(run_id)
    if not detail:
        return JSONResponse({"error": "not found"}, status_code=404)
    return detail


@app.delete("/api/runs/{run_id}")
async def api_delete_run(run_id: int):
    delete_run(run_id)
    return {"status": "deleted"}


@app.get("/api/runs/{run_id}/export")
async def api_export_run(run_id: int, fmt: str = "json"):
    detail = get_run_detail(run_id)
    if not detail:
        return JSONResponse({"error": "not found"}, status_code=404)

    if fmt == "csv":
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["run_id","run_name","protocol","target","status",
                         "started_at","ended_at","duration_sec",
                         "packets_sent","peak_pps","errors"])
        writer.writerow([detail["id"], detail["name"], detail["protocol"],
                         detail["target"], detail["status"],
                         detail["started_at"], detail["ended_at"],
                         detail["duration_sec"], detail["packets_sent"],
                         detail["peak_pps"], detail["errors"]])
        writer.writerow([])
        writer.writerow(["#","ts","proto","dst","port","size"])
        for p in detail.get("captures", []):
            writer.writerow([p["seq"], p["ts"], p["proto"],
                             p["dst"], p["port"], p["size"]])
        output.seek(0)
        return StreamingResponse(
            iter([output.getvalue()]),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="run_{run_id}.csv"'},
        )

    # default: JSON
    return StreamingResponse(
        iter([json.dumps(detail, indent=2)]),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="run_{run_id}.json"'},
    )


# ── Saved Profiles ────────────────────────────────────────────────────────────
@app.get("/api/profiles")
async def api_get_profiles():
    return {"profiles": get_profiles()}


@app.post("/api/profiles")
async def api_save_profile(body: dict):
    name   = body.get("name", "").strip()
    config = body.get("config", {})
    if not name:
        return JSONResponse({"error": "name required"}, status_code=400)
    return save_profile(name, config)


@app.delete("/api/profiles/{name}")
async def api_delete_profile(name: str):
    delete_profile(name)
    return {"status": "deleted"}


@app.post("/api/profiles/{name}/use")
async def api_use_profile(name: str):
    use_profile(name)
    profiles = get_profiles()
    p = next((x for x in profiles if x["name"] == name), None)
    return p or JSONResponse({"error": "not found"}, status_code=404)


# ── GTPv2 Packet Validator ────────────────────────────────────────────────────
@app.post("/api/validate/gtp")
async def api_validate_gtp(body: dict):
    """
    Validate a raw GTPv2-C packet.
    Body: { "hex": "4801..." }  OR  { "b64": "SAEAAA..." }
    Returns: { "issues": [ { severity, ie_type, ie_name, instance, description } ] }
    """
    import binascii, base64
    raw = None
    if "hex" in body:
        try:
            raw = binascii.unhexlify(body["hex"].replace(" ", "").replace(":", ""))
        except Exception as e:
            return JSONResponse({"error": f"bad hex: {e}"}, status_code=400)
    elif "b64" in body:
        try:
            raw = base64.b64decode(body["b64"])
        except Exception as e:
            return JSONResponse({"error": f"bad base64: {e}"}, status_code=400)
    else:
        return JSONResponse({"error": "provide 'hex' or 'b64'"}, status_code=400)

    from engines.protocols.gtpv2 import GTPv2Validator
    issues = GTPv2Validator.check(raw)
    return {
        "length": len(raw),
        "issues": [
            {
                "severity":    i.severity,
                "ie_type":     i.ie_type,
                "ie_name":     i.ie_name,
                "instance":    i.instance,
                "description": i.description,
            }
            for i in issues
        ],
        "ok": all(i.severity != "ERROR" for i in issues),
    }


# ── Static ────────────────────────────────────────────────────────────────────
_static = os.path.join(os.path.dirname(__file__), "static")
os.makedirs(_static, exist_ok=True)


@app.get("/")
async def root():
    return FileResponse(os.path.join(_static, "index.html"))


app.mount("/", StaticFiles(directory=_static, html=True), name="static")
