"""Incident store: DynamoDB in AWS (NIGHTSHIFT_TABLE set), JSON files locally."""
from __future__ import annotations

import json
import os
import time
import uuid
from decimal import Decimal
from pathlib import Path
from typing import Any

LOCAL = Path(os.environ.get("NIGHTSHIFT_DATA", Path(__file__).resolve().parents[2] / "incidents"))


def new_id() -> str:
    return time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6]


class Store:
    def __init__(self) -> None:
        self.table_name = os.environ.get("NIGHTSHIFT_TABLE")
        if self.table_name:
            import boto3

            self.table = boto3.resource("dynamodb").Table(self.table_name)
        else:
            LOCAL.mkdir(parents=True, exist_ok=True)

    def put(self, item: dict[str, Any]) -> None:
        if self.table_name:
            self.table.put_item(Item=json.loads(json.dumps(item, default=str), parse_float=Decimal))
        else:
            (LOCAL / f"{item['id']}.json").write_text(json.dumps(item, indent=1, default=str))

    def get(self, incident_id: str) -> dict[str, Any] | None:
        if self.table_name:
            r = self.table.get_item(Key={"id": incident_id}).get("Item")
            return json.loads(json.dumps(r, default=_num)) if r else None
        p = LOCAL / f"{incident_id}.json"
        return json.loads(p.read_text()) if p.exists() else None

    def list(self, limit: int = 50) -> list[dict[str, Any]]:
        if self.table_name:
            items = self.table.scan(ProjectionExpression="id, created, #s, title, severity, account, source",
                                    ExpressionAttributeNames={"#s": "status"}).get("Items", [])
            items = json.loads(json.dumps(items, default=_num))
        else:
            items = []
            for p in LOCAL.glob("*.json"):
                d = json.loads(p.read_text())
                items.append({k: d.get(k) for k in ("id", "created", "status", "title", "severity", "account", "source")})
        return sorted(items, key=lambda x: x.get("created") or "", reverse=True)[:limit]


def _num(o):
    if isinstance(o, Decimal):
        return int(o) if o == o.to_integral_value() else float(o)
    raise TypeError
