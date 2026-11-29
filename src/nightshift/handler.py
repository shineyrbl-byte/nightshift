"""AWS Lambda entry point: an EventBridge rule sends every CloudWatch "Alarm State Change" (into ALARM) here.

The alarm may come from this account or, via EventBridge cross-account forwarding, from a managed customer
account. Nightshift investigates through the read-only role in that account (accounts.json), stores the
report in DynamoDB and publishes a short summary to SNS (email / Slack / PagerDuty subscribers).
"""
from __future__ import annotations

import json
import os
from typing import Any

from .evidence import Account, LiveBackend
from .service import run_triage, start_record
from .store import Store


def _accounts() -> list[Account]:
    raw = os.environ.get("NIGHTSHIFT_ACCOUNTS_JSON")
    return [Account(**a) for a in json.loads(raw)] if raw else []


def alert_text(event: dict[str, Any]) -> tuple[str, str]:
    d = event.get("detail", {})
    acct = event.get("account", "")
    name = d.get("alarmName", "?")
    st = d.get("state", {})
    cfg = (d.get("configuration") or {}).get("metrics") or []
    metric = ""
    if cfg and cfg[0].get("metricStat"):
        m = cfg[0]["metricStat"]["metric"]
        metric = f" Metric {m.get('namespace')}/{m.get('name')} {m.get('dimensions')}."
    text = (f"CloudWatch alarm '{name}' is in {st.get('value')} in account {acct} (region {event.get('region')}): "
            f"{st.get('reason', '')}{metric}")
    return text, acct


def lambda_handler(event: dict[str, Any], context: Any = None) -> dict[str, Any]:
    if event.get("detail-type") != "CloudWatch Alarm State Change" or event.get("detail", {}).get("state", {}).get("value") != "ALARM":
        return {"skipped": True}
    text, acct = alert_text(event)
    accounts = _accounts()
    backend = LiveBackend([a for a in accounts if a.id == acct] or accounts) if accounts else LiveBackend()
    store = Store()
    item = run_triage(store, start_record(store, text, source="eventbridge", account=acct), backend)
    topic = os.environ.get("NIGHTSHIFT_TOPIC_ARN")
    if topic and item.get("status") == "triaged":
        import boto3

        r = item["report"]
        msg = (f"[{r['severity']}] {r['title']}\n\nRoot cause ({round(r['confidence'] * 100)}% confidence): {r['root_cause']}\n\n"
               f"First step: {r['next_steps'][0]['action'] if r['next_steps'] else '-'}\n\nCustomer update draft:\n{r['customer_update']}\n\n"
               f"Incident {item['id']} · {item['seconds']} s · ${item['cost_usd']}")
        boto3.client("sns").publish(TopicArn=topic, Subject=f"[{r['severity']}] {r['title']}"[:99], Message=msg)
    return {"id": item["id"], "status": item["status"]}
