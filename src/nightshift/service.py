"""Run a triage end to end and record it: shared by the web API and the Lambda handler."""
from __future__ import annotations

import time
from typing import Any

from .agent import DEFAULT_MODEL, triage
from .evidence import Backend, ReplayBackend
from .score import price_for, score
from .store import Store, new_id


def start_record(store: Store, alert: str, source: str, account: str | None = None, scenario: str | None = None) -> dict[str, Any]:
    item = {"id": new_id(), "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "status": "investigating",
            "alert": alert, "source": source, "account": account, "scenario": scenario, "title": alert[:90]}
    store.put(item)
    return item


def run_triage(store: Store, item: dict[str, Any], backend: Backend, model_id: str = DEFAULT_MODEL) -> dict[str, Any]:
    try:
        run = triage(item["alert"], backend, model_id=model_id)
        pin, pout = price_for(model_id)
        item.update({
            "status": "triaged",
            "title": run.report.title,
            "severity": run.report.severity,
            "report": run.report.model_dump(),
            "trail": run.trail,
            "seconds": round(run.seconds, 1),
            "tokens": {"input": run.input_tokens, "output": run.output_tokens},
            "cost_usd": round(run.input_tokens / 1e6 * pin + run.output_tokens / 1e6 * pout, 4),
            "model": model_id,
        })
        if isinstance(backend, ReplayBackend):
            item["score"] = score(run.report, backend.data["expected"])
    except Exception as e:  # noqa: BLE001 – record the failure, never lose the incident
        item.update({"status": "failed", "error": f"{type(e).__name__}: {e}"})
    store.put(item)
    return item
