"""Web API + dashboard.

    uv run uvicorn nightshift.api:app --port 8000      → http://localhost:8000

Endpoints:
  GET  /api/scenarios                 recorded incidents you can replay
  POST /api/triage {"scenario": ...}  replay a recorded incident through the agent
  POST /api/triage {"alert": ..., "account_id": ...}   live triage against real AWS (read-only)
  GET  /api/incidents                 list
  GET  /api/incidents/{id}            full report + evidence trail
"""
from __future__ import annotations

import json
import os
import threading
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from .evidence import SCENARIOS, LiveBackend, ReplayBackend
from .service import run_triage, start_record
from .store import Store

app = FastAPI(title="Nightshift")
store = Store()
WEB = Path(__file__).resolve().parent / "web" / "index.html"
LIVE_ENABLED = os.environ.get("NIGHTSHIFT_LIVE", "0") == "1"


class TriageRequest(BaseModel):
    scenario: str | None = None
    alert: str | None = None
    account_id: str | None = None


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return WEB.read_text()


@app.get("/api/scenarios")
def scenarios():
    out = []
    for p in sorted(SCENARIOS.glob("*.json")):
        d = json.loads(p.read_text())
        acct = next(a for a in d["accounts"] if d["evidence"][a["id"]]["alarms"])
        out.append({"name": d["name"], "title": d["title"], "customer": acct["customer"], "account": acct["name"], "alert": d["alert"]})
    return {"scenarios": out, "live_enabled": LIVE_ENABLED}


@app.post("/api/triage")
def triage_endpoint(req: TriageRequest):
    if req.scenario:
        try:
            backend = ReplayBackend(req.scenario)
        except FileNotFoundError:
            raise HTTPException(404, "unknown scenario")
        acct = next(a for a in backend.data["accounts"] if backend.data["evidence"][a["id"]]["alarms"])
        item = start_record(store, backend.data["alert"], source="replay", account=acct["name"], scenario=req.scenario)
    elif req.alert:
        if not LIVE_ENABLED:
            raise HTTPException(403, "live triage is disabled on this deployment (set NIGHTSHIFT_LIVE=1)")
        backend = LiveBackend.from_file(os.environ["NIGHTSHIFT_ACCOUNTS"]) if os.environ.get("NIGHTSHIFT_ACCOUNTS") else LiveBackend()
        item = start_record(store, req.alert[:2000], source="live", account=req.account_id)
    else:
        raise HTTPException(400, "give a scenario or an alert")
    threading.Thread(target=run_triage, args=(store, item, backend), daemon=True).start()
    return {"id": item["id"], "status": item["status"]}


@app.get("/api/incidents")
def incidents():
    return {"incidents": store.list()}


@app.get("/api/incidents/{incident_id}")
def incident(incident_id: str):
    item = store.get(incident_id)
    if not item:
        raise HTTPException(404, "not found")
    return item
