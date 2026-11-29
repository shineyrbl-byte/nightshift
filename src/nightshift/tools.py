"""The agent's read-only toolbox, bound to a Backend. Every call and result is recorded in a trail,
so the report can show exactly what the agent looked at (and a human can check its reasoning)."""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any

from strands import tool

from .evidence import Backend


@dataclass
class Trail:
    steps: list[dict[str, Any]] = field(default_factory=list)

    def record(self, name: str, args: dict[str, Any], result: Any, started: float) -> Any:
        self.steps.append({
            "tool": name,
            "args": args,
            "result": result,
            "ms": round((time.perf_counter() - started) * 1000),
        })
        return result


def _safe(fn, trail: Trail, name: str, args: dict[str, Any]) -> Any:
    t = time.perf_counter()
    try:
        return trail.record(name, args, fn(), t)
    except Exception as e:  # tools never crash the investigation; the agent sees the error and adapts
        return trail.record(name, args, {"error": f"{type(e).__name__}: {e}"}, t)


def make_tools(backend: Backend, trail: Trail) -> list[Any]:
    @tool
    def list_accounts() -> list[dict[str, str]]:
        """List the AWS accounts Nightshift manages: id, name, owning customer and region."""
        return _safe(lambda: [{"id": a.id, "name": a.name, "customer": a.customer, "region": a.region} for a in backend.accounts()],
                     trail, "list_accounts", {})

    @tool
    def get_alarm(account_id: str, alarm_name: str) -> dict[str, Any]:
        """Get a CloudWatch alarm's configuration, current state, reason and recent state history.

        Args:
            account_id: 12-digit AWS account id
            alarm_name: exact CloudWatch alarm name
        """
        return _safe(lambda: backend.alarm(account_id, alarm_name), trail, "get_alarm", {"account_id": account_id, "alarm_name": alarm_name})

    @tool
    def get_metric(account_id: str, namespace: str, metric: str, dimensions: dict[str, str], minutes: int = 120) -> dict[str, Any]:
        """Summarise a CloudWatch metric over the last N minutes: min/max/latest, first threshold breach and the sharpest change.

        Args:
            account_id: 12-digit AWS account id
            namespace: e.g. AWS/Lambda, AWS/RDS, AWS/ApiGateway, CWAgent
            metric: e.g. Errors, Throttles, CPUUtilization, 5XXError, disk_used_percent
            dimensions: e.g. {"FunctionName": "checkout-api"}
            minutes: look-back window (default 120)
        """
        args = {"account_id": account_id, "namespace": namespace, "metric": metric, "dimensions": dimensions, "minutes": minutes}
        return _safe(lambda: backend.metric(account_id, namespace, metric, dimensions, minutes), trail, "get_metric", args)

    @tool
    def recent_changes(account_id: str, minutes: int = 180, resource: str = "") -> list[dict[str, Any]]:
        """List CloudTrail WRITE events (deploys, config changes, policy edits) in the last N minutes. Most incidents follow a change.

        Args:
            account_id: 12-digit AWS account id
            minutes: look-back window (default 180)
            resource: optional substring to filter on, e.g. a function or bucket name
        """
        args = {"account_id": account_id, "minutes": minutes, "resource": resource}
        return _safe(lambda: backend.changes(account_id, minutes, resource or None), trail, "recent_changes", args)

    @tool
    def search_logs(account_id: str, log_group: str, pattern: str = "ERROR", minutes: int = 60) -> dict[str, Any]:
        """Search a CloudWatch Logs group and return distinct matching messages with counts and first/last seen.

        Args:
            account_id: 12-digit AWS account id
            log_group: e.g. /aws/lambda/checkout-api
            pattern: text to match, e.g. ERROR, Exception, timeout ('' for everything)
            minutes: look-back window (default 60)
        """
        args = {"account_id": account_id, "log_group": log_group, "pattern": pattern, "minutes": minutes}
        return _safe(lambda: backend.logs(account_id, log_group, pattern, minutes), trail, "search_logs", args)

    @tool
    def describe_resource(account_id: str, resource_id: str) -> dict[str, Any]:
        """Describe a resource's current configuration: a Lambda function name/ARN, EC2 instance id, RDS instance id, S3 bucket or API.

        Args:
            account_id: 12-digit AWS account id
            resource_id: name, id or ARN
        """
        return _safe(lambda: backend.resource(account_id, resource_id), trail, "describe_resource", {"account_id": account_id, "resource_id": resource_id})

    return [list_accounts, get_alarm, get_metric, recent_changes, search_logs, describe_resource]


def compact(result: Any, limit: int = 1200) -> str:
    s = json.dumps(result, default=str)
    return s if len(s) <= limit else s[:limit] + "…"
