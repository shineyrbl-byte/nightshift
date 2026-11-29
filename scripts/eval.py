"""Run the agent on every replay scenario and score it.

    uv run python scripts/eval.py                    # default model
    NIGHTSHIFT_MODEL=us.amazon.nova-lite-v1:0 uv run python scripts/eval.py
    uv run python scripts/eval.py --runs 3           # repeat to measure consistency

Writes docs/eval.json and prints a table. Needs AWS credentials with bedrock:InvokeModel (Converse) access.
"""
from __future__ import annotations

import argparse
import json
import statistics
import time
from pathlib import Path

from nightshift.agent import DEFAULT_MODEL, triage
from nightshift.evidence import SCENARIOS, ReplayBackend
from nightshift.score import price_for, score

ROOT = Path(__file__).resolve().parents[1]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=1)
    ap.add_argument("--model", default=DEFAULT_MODEL)
    ap.add_argument("--only", default="")
    a = ap.parse_args()
    names = sorted(p.stem for p in SCENARIOS.glob("*.json"))
    if a.only:
        names = [n for n in names if n in a.only.split(",")]
    pin, pout = price_for(a.model)
    rows = []
    for name in names:
        for r in range(a.runs):
            b = ReplayBackend(name)
            t = time.time()
            try:
                run = triage(b.data["alert"], b, model_id=a.model)
            except Exception as e:  # noqa: BLE001
                rows.append({"scenario": name, "run": r, "error": f"{type(e).__name__}: {e}"})
                print(f"{name:22} ERROR {e}")
                continue
            sc = score(run.report, b.data["expected"])
            cost = run.input_tokens / 1e6 * pin + run.output_tokens / 1e6 * pout
            rows.append({"scenario": name, "run": r, "seconds": round(run.seconds, 1), "tool_calls": len(run.trail),
                         "input_tokens": run.input_tokens, "output_tokens": run.output_tokens, "cost_usd": round(cost, 4),
                         "severity": run.report.severity, "suspected_change": run.report.suspected_change.event if run.report.suspected_change else None,
                         "root_cause": run.report.root_cause, **sc})
            print(f"{name:22} {sc['passed']}/{sc['total']}  {'✔' if sc['correct_diagnosis'] else '✘'}  {run.seconds:5.1f}s  "
                  f"{len(run.trail):2d} tools  ${cost:.4f}  {run.report.severity}  {rows[-1]['suspected_change']}")
    ok = [x for x in rows if "error" not in x]
    summary = {
        "model": a.model,
        "runs": len(rows),
        "errors": len(rows) - len(ok),
        "correct_diagnosis": sum(x["correct_diagnosis"] for x in ok),
        "checks_passed": sum(x["passed"] for x in ok),
        "checks_total": sum(x["total"] for x in ok),
        "median_seconds": statistics.median([x["seconds"] for x in ok]) if ok else None,
        "median_tool_calls": statistics.median([x["tool_calls"] for x in ok]) if ok else None,
        "total_cost_usd": round(sum(x["cost_usd"] for x in ok), 4),
        "mean_cost_per_triage_usd": round(statistics.mean([x["cost_usd"] for x in ok]), 4) if ok else None,
    }
    print(json.dumps(summary, indent=1))
    (ROOT / "docs").mkdir(exist_ok=True)
    (ROOT / "docs/eval.json").write_text(json.dumps({"summary": summary, "runs": rows}, indent=1))


if __name__ == "__main__":
    main()
