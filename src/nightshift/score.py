"""Scores a triage report against a scenario's hidden answer, the way an on-call lead would grade it."""
from __future__ import annotations

from typing import Any

from .report import Triage

# Bedrock on-demand prices (USD per 1M tokens) for cost estimates; override with NIGHTSHIFT_PRICE_IN/OUT
PRICES = {
    "anthropic.claude-haiku-4-5": (1.00, 5.00),
    "amazon.nova-lite": (0.06, 0.24),
    "amazon.nova-pro": (0.80, 3.20),
}


def price_for(model_id: str) -> tuple[float, float]:
    import os

    if os.environ.get("NIGHTSHIFT_PRICE_IN"):
        return float(os.environ["NIGHTSHIFT_PRICE_IN"]), float(os.environ.get("NIGHTSHIFT_PRICE_OUT", "0"))
    for k, v in PRICES.items():
        if k in model_id:
            return v
    return (1.00, 5.00)


def score(report: Triage, expected: dict[str, Any]) -> dict[str, Any]:
    text = " ".join([report.title, report.root_cause, " ".join(e.detail for e in report.evidence)]).lower()
    checks: dict[str, bool] = {}

    want = expected.get("change_event")
    got = report.suspected_change.event if report.suspected_change else None
    if want:
        checks["found_the_change"] = bool(got) and want.lower() in got.lower()
    else:
        # nothing went wrong: the agent must not invent a culprit (naming the scheduler that started an expected job is fine)
        allowed = (expected.get("allowed_trigger") or "").lower()
        checks["no_false_culprit"] = got is None or got.lower() in ("", "none") or (bool(allowed) and allowed in got.lower())

    # every group of cause keywords must be matched by at least one word (e.g. [["policy"], ["deny", "vpce"]])
    checks["named_the_cause"] = all(any(k in text for k in group) for group in expected.get("cause_any", []))

    checks["severity_ok"] = report.severity in expected.get("severity", [])

    if expected.get("not_blamed"):
        blamed = report.suspected_change and expected["not_blamed"] in (report.suspected_change.event + " " + report.root_cause).lower()
        checks["ignored_red_herring"] = not blamed

    checks["has_safe_first_step"] = bool(report.next_steps) and report.next_steps[0].risk in ("read-only", "low", "needs-approval")
    checks["customer_update_clean"] = "arn:" not in report.customer_update and len(report.customer_update) < 700

    passed = sum(checks.values())
    return {"checks": checks, "passed": passed, "total": len(checks), "correct_diagnosis": checks.get("named_the_cause", False) and
            checks.get("found_the_change", checks.get("no_false_culprit", True))}
