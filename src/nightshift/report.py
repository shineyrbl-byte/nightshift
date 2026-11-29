"""The triage report the agent must produce: structured, so it can be stored, scored and rendered."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class Evidence(BaseModel):
    source: Literal["alarm", "metric", "cloudtrail", "logs", "resource"] = Field(description="Which tool the fact came from")
    detail: str = Field(description="The specific fact, quoting the value, timestamp or log line")


class SuspectedChange(BaseModel):
    event: str = Field(description="CloudTrail event name, e.g. UpdateFunctionConfiguration")
    event_id: str | None = Field(default=None, description="CloudTrail event id, if known")
    actor: str = Field(description="Who made the change (IAM ARN or user)")
    time: str = Field(description="When, as reported by CloudTrail")
    minutes_before_alarm: float | None = Field(default=None, description="How long before the alarm fired")


class NextStep(BaseModel):
    action: str = Field(description="What to do, in one sentence")
    command: str | None = Field(default=None, description="An AWS CLI command a human can review and run, if applicable")
    risk: Literal["read-only", "low", "needs-approval"] = Field(description="read-only: just looks; low: easily reversed; needs-approval: changes production")


class Triage(BaseModel):
    title: str = Field(description="Short incident title, e.g. 'checkout-api Lambda failing: DB host misconfigured'")
    severity: Literal["SEV1", "SEV2", "SEV3", "SEV4"] = Field(description="SEV1 customer-facing outage … SEV4 no impact / informational")
    root_cause: str = Field(description="The most likely cause, in plain English, two sentences at most")
    confidence: float = Field(ge=0, le=1, description="0–1: how sure, given the evidence")
    suspected_change: SuspectedChange | None = Field(default=None, description="The change that most likely triggered it, if any")
    evidence: list[Evidence] = Field(description="3–6 facts that support the root cause, each from a tool result")
    ruled_out: list[str] = Field(default_factory=list, description="Other explanations checked and rejected, with why")
    blast_radius: str = Field(description="What and who is affected")
    next_steps: list[NextStep] = Field(description="Ordered remediation and verification steps")
    customer_update: str = Field(description="A 2–3 sentence status update the MSP can send the customer: plain, calm, no internal jargon")
