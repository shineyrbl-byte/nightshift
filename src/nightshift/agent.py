"""The on-call agent: a Strands Agent on Amazon Bedrock that investigates an alarm with read-only tools
and returns a structured Triage report."""
from __future__ import annotations

import os
import time
from dataclasses import dataclass
from typing import Any

from strands import Agent
from strands.models import BedrockModel

from .evidence import Backend
from .report import Triage
from .tools import Trail, make_tools

DEFAULT_MODEL = os.environ.get("NIGHTSHIFT_MODEL", "us.anthropic.claude-haiku-4-5-20251001-v1:0")
REGION = os.environ.get("NIGHTSHIFT_BEDROCK_REGION", os.environ.get("AWS_REGION", "us-east-1"))

SYSTEM_PROMPT = """You are Nightshift, the on-call site reliability engineer for a managed service provider (MSP).
An alarm has fired in one of the customer AWS accounts you manage. Investigate it the way a senior engineer would, then report.

How to investigate:
1. Read the alarm (get_alarm) to learn the metric, threshold and when it fired.
2. Look at the metric around that time (get_metric) and any related metrics (errors vs throttles vs latency, CPU vs connections).
3. Check what changed shortly before (recent_changes). Most incidents follow a deploy, config change or policy edit.
   Ignore routine noise (tagging, read-only console activity, unrelated resources), but say what you ruled out.
4. Read the logs of the affected service (search_logs) for the actual error.
5. Describe the resource (describe_resource) if its configuration matters.
Use only the tools. Never guess a value you did not see. Prefer 4–10 tool calls; stop when the evidence is conclusive.

Match your look-back window to the problem:
- Sudden failures (errors, 5xx, throttles, CPU spikes) usually follow a change in the last few hours.
- Gradual problems (disk or memory filling, slow latency creep, cost growth) build for many hours or days: look at the
  metric over 24–48 h to find when the trend started, and search changes over that whole period (minutes=2880).
- If a metric summary says the trend was already rising at the start of the window, query a longer window.
- Don't filter recent_changes by resource when the cause could be a parameter, policy, feature flag or config elsewhere.
- For "something is filling up", find WHAT is growing (search logs with an empty pattern to see what is being written).

How to judge:
- Correlate timestamps: a change a few minutes before the first breach is a strong suspect; one after it is not the cause.
- Distinguish symptoms from causes (e.g. high CPU is a symptom; the unindexed query that caused it is the cause).
- Severity: SEV1 = customer-facing outage or data at risk; SEV2 = major degradation; SEV3 = minor / partial; SEV4 = no customer impact.
- Severity is about customer impact, not about how alarming the metric looks. Non-production environments (staging, dev,
  test) without customer impact are SEV4.
- If the alarm is caused by expected behaviour (e.g. a scheduled job doing its normal work), it is SEV4: say so, and
  suggest tuning the alarm (threshold, schedule-aware suppression) instead of a fix.

Remediation:
- You can only look; you never change anything. Propose next steps as reviewable AWS CLI commands.
- Mark each step's risk honestly: read-only, low (easily reversed) or needs-approval (changes production).
- Prefer the smallest safe fix first (e.g. roll back the bad change), then follow-ups (alerting, tests).

The customer update is for a non-technical customer: calm, specific about impact and what is being done, no blame, no internal ARNs."""


@dataclass
class TriageRun:
    report: Triage
    trail: list[dict[str, Any]]
    seconds: float
    input_tokens: int
    output_tokens: int
    model_id: str


def triage(alert: str, backend: Backend, model_id: str = DEFAULT_MODEL, region: str = REGION) -> TriageRun:
    """Investigate an alert (free text or a CloudWatch alarm notification) and return the report plus the evidence trail."""
    trail = Trail()
    model = BedrockModel(model_id=model_id, region_name=region, temperature=0.1, max_tokens=4000)
    agent = Agent(model=model, tools=make_tools(backend, trail), system_prompt=SYSTEM_PROMPT, callback_handler=None)
    started = time.perf_counter()
    result = agent(f"ALERT:\n{alert}\n\nInvestigate and produce the triage report.", structured_output_model=Triage)
    seconds = time.perf_counter() - started
    usage = _usage(result)
    report = result.structured_output
    if not isinstance(report, Triage):
        raise RuntimeError("the model did not return a structured triage report")
    return TriageRun(report=report, trail=trail.steps, seconds=seconds, input_tokens=usage[0], output_tokens=usage[1], model_id=model_id)


def _usage(result: Any) -> tuple[int, int]:
    try:
        u = result.metrics.accumulated_usage
        return int(u.get("inputTokens", 0)), int(u.get("outputTokens", 0))
    except Exception:  # noqa: BLE001 – metrics shape varies across versions; usage is informational
        return 0, 0
