"""Where the agent's evidence comes from.

Every tool the agent can call goes through a Backend. Two implementations:
  * LiveBackend   – real AWS APIs through boto3, assuming a READ-ONLY role in each managed account.
  * ReplayBackend – a recorded incident (scenarios/*.json), so the agent can be demoed and scored
                    without touching anyone's infrastructure.
All methods are read-only by construction: there is no code path here that changes a resource.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Protocol

SCENARIOS = Path(__file__).resolve().parents[2] / "scenarios"


@dataclass
class Account:
    id: str
    name: str
    customer: str
    region: str = "us-east-1"
    role_arn: str | None = None  # read-only role to assume; None = use the local credentials
    external_id: str | None = None


class Backend(Protocol):
    def accounts(self) -> list[Account]: ...
    def alarm(self, account_id: str, alarm_name: str) -> dict[str, Any]: ...
    def metric(self, account_id: str, namespace: str, metric: str, dimensions: dict[str, str], minutes: int) -> dict[str, Any]: ...
    def changes(self, account_id: str, minutes: int, resource: str | None) -> list[dict[str, Any]]: ...
    def logs(self, account_id: str, log_group: str, pattern: str, minutes: int) -> dict[str, Any]: ...
    def resource(self, account_id: str, resource_id: str) -> dict[str, Any]: ...


def summarize_series(points: list[tuple[str, float]], threshold: float | None = None) -> dict[str, Any]:
    """Compress a metric series into what an engineer actually reads: range, current value, and when it broke."""
    if not points:
        return {"datapoints": 0, "note": "no data in this window"}
    values = [v for _, v in points]
    out: dict[str, Any] = {
        "datapoints": len(points),
        "min": round(min(values), 3),
        "max": round(max(values), 3),
        "latest": round(values[-1], 3),
        "first": round(values[0], 3),
    }
    if threshold is not None:
        breach = next((t for t, v in points if v >= threshold), None)
        out["first_breach"] = breach
    # where the series changed most sharply: usually the onset of the incident
    if len(points) > 2:
        jumps = [(abs(points[i][1] - points[i - 1][1]), points[i][0]) for i in range(1, len(points))]
        out["sharpest_change_at"] = max(jumps)[1]
    out["recent"] = [[t, round(v, 3)] for t, v in points[-6:]]
    # a series that is already climbing at the start of the window hides its onset: say so, so the
    # investigator widens the window instead of concluding "no recent cause"
    n = len(values)
    if n >= 2:
        rises = sum(1 for i in range(1, n) if values[i] > values[i - 1])
        if values[-1] > values[0] * 1.02 and rises >= 0.7 * (n - 1):
            out["note"] = "rising steadily across the whole window: the onset is earlier than this window; query a longer one"
    return out


# ----------------------------------------------------------------------------- replay


class ReplayBackend:
    """Serves a recorded incident. The scenario file holds exactly what the AWS APIs returned."""

    def __init__(self, scenario: str | Path):
        path = Path(scenario)
        if not path.suffix:
            path = SCENARIOS / f"{scenario}.json"
        self.data = json.loads(path.read_text())
        self.name = path.stem

    def accounts(self) -> list[Account]:
        return [Account(**a) for a in self.data["accounts"]]

    def _acct(self, account_id: str) -> dict[str, Any]:
        acct = self.data["evidence"].get(account_id)
        if acct is None:
            raise ValueError(f"unknown account {account_id}; call list_accounts first")
        return acct

    def alarm(self, account_id: str, alarm_name: str) -> dict[str, Any]:
        alarms = self._acct(account_id).get("alarms", {})
        if alarm_name not in alarms:
            return {"error": f"no alarm named {alarm_name!r}", "alarms_in_account": sorted(alarms)}
        return alarms[alarm_name]

    def metric(self, account_id: str, namespace: str, metric: str, dimensions: dict[str, str], minutes: int) -> dict[str, Any]:
        for m in self._acct(account_id).get("metrics", []):
            if m["namespace"] == namespace and m["metric"] == metric and all(m["dimensions"].get(k) == v for k, v in dimensions.items()):
                pts = [(p[0], float(p[1])) for p in m["points"]][-max(1, minutes // m.get("period_minutes", 5)):]
                return {"namespace": namespace, "metric": metric, "dimensions": m["dimensions"], "stat": m.get("stat", "Average"),
                        **summarize_series(pts, m.get("threshold"))}
        known = [f"{m['namespace']}/{m['metric']} {m['dimensions']}" for m in self._acct(account_id).get("metrics", [])]
        return {"error": "no such metric in this account", "available": known}

    def changes(self, account_id: str, minutes: int, resource: str | None) -> list[dict[str, Any]]:
        events = self._acct(account_id).get("cloudtrail", [])
        # honour the look-back window relative to the recorded "now", like the live API would
        now = datetime.fromisoformat(self.data["now"].replace("Z", "+00:00"))
        cutoff = now - timedelta(minutes=minutes)
        events = [e for e in events if datetime.fromisoformat(e["time"].replace("Z", "+00:00")) >= cutoff]
        events = sorted(events, key=lambda e: e["time"], reverse=True)
        if resource:
            events = [e for e in events if resource in json.dumps(e)]
        return events

    def logs(self, account_id: str, log_group: str, pattern: str, minutes: int) -> dict[str, Any]:
        groups = self._acct(account_id).get("logs", {})
        if log_group not in groups:
            return {"error": f"no log group {log_group!r}", "log_groups": sorted(groups)}
        rx = re.compile(re.escape(pattern) if pattern else ".", re.I)
        lines = [l for l in groups[log_group] if rx.search(l["message"])]
        return group_log_lines(lines)

    def resource(self, account_id: str, resource_id: str) -> dict[str, Any]:
        res = self._acct(account_id).get("resources", {})
        for key, val in res.items():
            if resource_id in key or key in resource_id:
                return val
        return {"error": f"no resource matching {resource_id!r}", "resources": sorted(res)}


def group_log_lines(lines: list[dict[str, Any]], top: int = 8) -> dict[str, Any]:
    """Collapse log lines into distinct messages with counts (numbers and ids normalised), newest example kept."""
    groups: dict[str, dict[str, Any]] = {}
    for l in lines:
        key = re.sub(r"\b[0-9a-f]{8,}\b|\d+", "#", l["message"])[:200]
        g = groups.setdefault(key, {"count": 0, "first_seen": l["timestamp"], "example": l["message"]})
        g["count"] += 1
        g["last_seen"] = l["timestamp"]
    ranked = sorted(groups.values(), key=lambda g: -g["count"])[:top]
    return {"matching_lines": len(lines), "distinct_messages": len(groups), "top": ranked}


# ----------------------------------------------------------------------------- live


@dataclass
class LiveBackend:
    """Real AWS, read-only. Accounts come from config (accounts.json) or default to the local credentials."""

    accounts_list: list[Account] = field(default_factory=list)
    _sessions: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        import boto3

        if not self.accounts_list:
            sess = boto3.session.Session()
            ident = sess.client("sts").get_caller_identity()
            self.accounts_list = [Account(id=ident["Account"], name="this account", customer="(local)", region=sess.region_name or "us-east-1")]

    @classmethod
    def from_file(cls, path: str | Path) -> "LiveBackend":
        return cls([Account(**a) for a in json.loads(Path(path).read_text())])

    def accounts(self) -> list[Account]:
        return self.accounts_list

    def _session(self, account_id: str):
        import boto3

        if account_id in self._sessions:
            return self._sessions[account_id]
        acct = next((a for a in self.accounts_list if a.id == account_id), None)
        if acct is None:
            raise ValueError(f"account {account_id} is not managed by Nightshift")
        if acct.role_arn:
            kwargs: dict[str, Any] = {"RoleArn": acct.role_arn, "RoleSessionName": "nightshift-triage", "DurationSeconds": 900}
            if acct.external_id:
                kwargs["ExternalId"] = acct.external_id
            c = boto3.client("sts").assume_role(**kwargs)["Credentials"]
            sess = boto3.session.Session(aws_access_key_id=c["AccessKeyId"], aws_secret_access_key=c["SecretAccessKey"],
                                         aws_session_token=c["SessionToken"], region_name=acct.region)
        else:
            sess = boto3.session.Session(region_name=acct.region)
        self._sessions[account_id] = sess
        return sess

    def alarm(self, account_id: str, alarm_name: str) -> dict[str, Any]:
        cw = self._session(account_id).client("cloudwatch")
        found = cw.describe_alarms(AlarmNames=[alarm_name]).get("MetricAlarms", [])
        if not found:
            names = [a["AlarmName"] for a in cw.describe_alarms(MaxRecords=50).get("MetricAlarms", [])]
            return {"error": f"no alarm named {alarm_name!r}", "alarms_in_account": names}
        a = found[0]
        hist = cw.describe_alarm_history(AlarmName=alarm_name, HistoryItemType="StateUpdate", MaxRecords=5).get("AlarmHistoryItems", [])
        return {
            "name": a["AlarmName"], "state": a["StateValue"], "reason": a.get("StateReason"),
            "namespace": a.get("Namespace"), "metric": a.get("MetricName"),
            "dimensions": {d["Name"]: d["Value"] for d in a.get("Dimensions", [])},
            "threshold": a.get("Threshold"), "comparison": a.get("ComparisonOperator"), "period_seconds": a.get("Period"),
            "state_changed": a.get("StateUpdatedTimestamp").isoformat() if a.get("StateUpdatedTimestamp") else None,
            "history": [{"time": h["Timestamp"].isoformat(), "summary": h["HistorySummary"]} for h in hist],
        }

    def metric(self, account_id: str, namespace: str, metric: str, dimensions: dict[str, str], minutes: int) -> dict[str, Any]:
        cw = self._session(account_id).client("cloudwatch")
        end = datetime.now(timezone.utc)
        period = 60 if minutes <= 180 else 300
        resp = cw.get_metric_statistics(
            Namespace=namespace, MetricName=metric, Dimensions=[{"Name": k, "Value": v} for k, v in dimensions.items()],
            StartTime=end - timedelta(minutes=minutes), EndTime=end, Period=period, Statistics=["Average", "Sum", "Maximum"],
        )
        pts = sorted(resp.get("Datapoints", []), key=lambda p: p["Timestamp"])
        stat = "Sum" if metric in {"Errors", "Throttles", "5XXError", "4XXError", "Invocations", "Count"} else "Average"
        series = [(p["Timestamp"].strftime("%H:%M"), float(p[stat])) for p in pts]
        return {"namespace": namespace, "metric": metric, "dimensions": dimensions, "stat": stat, **summarize_series(series)}

    def changes(self, account_id: str, minutes: int, resource: str | None) -> list[dict[str, Any]]:
        ct = self._session(account_id).client("cloudtrail")
        end = datetime.now(timezone.utc)
        kwargs: dict[str, Any] = {"StartTime": end - timedelta(minutes=minutes), "EndTime": end, "MaxResults": 50,
                                  "LookupAttributes": [{"AttributeKey": "ReadOnly", "AttributeValue": "false"}]}
        out = []
        for e in ct.lookup_events(**kwargs).get("Events", []):
            detail = json.loads(e.get("CloudTrailEvent", "{}"))
            item = {
                "id": e.get("EventId"), "time": e["EventTime"].isoformat(), "event": e.get("EventName"), "source": e.get("EventSource"),
                "actor": (detail.get("userIdentity") or {}).get("arn") or e.get("Username"),
                "resources": [r.get("ResourceName") for r in e.get("Resources", [])],
                "request": _trim(detail.get("requestParameters")),
            }
            if not resource or resource in json.dumps(item):
                out.append(item)
        return out

    def logs(self, account_id: str, log_group: str, pattern: str, minutes: int) -> dict[str, Any]:
        logs = self._session(account_id).client("logs")
        start = int((datetime.now(timezone.utc) - timedelta(minutes=minutes)).timestamp() * 1000)
        try:
            resp = logs.filter_log_events(logGroupName=log_group, startTime=start, filterPattern=pattern or "", limit=200)
        except logs.exceptions.ResourceNotFoundException:
            groups = [g["logGroupName"] for g in logs.describe_log_groups(limit=50).get("logGroups", [])]
            return {"error": f"no log group {log_group!r}", "log_groups": groups}
        lines = [{"timestamp": datetime.fromtimestamp(e["timestamp"] / 1000, timezone.utc).strftime("%H:%M:%S"), "message": e["message"].strip()}
                 for e in resp.get("events", [])]
        return group_log_lines(lines)

    def resource(self, account_id: str, resource_id: str) -> dict[str, Any]:
        sess = self._session(account_id)
        if ":function:" in resource_id or resource_id.startswith("fn:") or not resource_id.startswith(("arn:", "i-", "db")):
            name = resource_id.split(":function:")[-1].removeprefix("fn:")
            try:
                c = sess.client("lambda").get_function_configuration(FunctionName=name)
                return {"type": "lambda", "name": c["FunctionName"], "runtime": c.get("Runtime"), "memory_mb": c.get("MemorySize"),
                        "timeout_s": c.get("Timeout"), "last_modified": c.get("LastModified"),
                        "environment_keys": sorted((c.get("Environment") or {}).get("Variables", {})),
                        "reserved_concurrency": sess.client("lambda").get_function_concurrency(FunctionName=name).get("ReservedConcurrentExecutions")}
            except Exception as e:  # noqa: BLE001 – fall through to other types
                if resource_id.startswith(("fn:",)) or ":function:" in resource_id:
                    return {"error": str(e)}
        if resource_id.startswith("i-"):
            i = sess.client("ec2").describe_instances(InstanceIds=[resource_id])["Reservations"][0]["Instances"][0]
            return {"type": "ec2", "id": i["InstanceId"], "instance_type": i["InstanceType"], "state": i["State"]["Name"], "launched": i["LaunchTime"].isoformat()}
        if resource_id.startswith("db"):
            d = sess.client("rds").describe_db_instances(DBInstanceIdentifier=resource_id)["DBInstances"][0]
            return {"type": "rds", "id": d["DBInstanceIdentifier"], "class": d["DBInstanceClass"], "engine": d["Engine"], "status": d["DBInstanceStatus"]}
        return {"error": f"don't know how to describe {resource_id!r}"}


def _trim(obj: Any, limit: int = 600) -> Any:
    """CloudTrail request parameters can be huge; keep enough to see what changed. Secrets are masked."""
    if obj is None:
        return None
    s = json.dumps(obj, default=str)
    s = re.sub(r'("(?:[A-Za-z_]*(?:PASSWORD|SECRET|TOKEN|KEY)[A-Za-z_]*)"\s*:\s*)"[^"]*"', r'\1"***"', s, flags=re.I)
    return json.loads(s) if len(s) <= limit else s[:limit] + "…"
