"""Generates the replay scenarios in scenarios/*.json.

Each scenario is a realistic incident across a small MSP estate (3 accounts, 2 customers), recorded in the
same shape the live AWS APIs return, plus a hidden `expected` answer used only by the evaluator.
Scenarios deliberately include red herrings: routine CloudTrail noise, an unrelated deploy, and one alarm
that is expected behaviour, so the agent has to reason rather than blame the latest change.
"""
from __future__ import annotations

import json
import math
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "scenarios"
ACCOUNTS = [
    {"id": "111122223333", "name": "acme-prod", "customer": "Acme Retail", "region": "us-east-1"},
    {"id": "444455556666", "name": "acme-staging", "customer": "Acme Retail", "region": "us-east-1"},
    {"id": "777788889999", "name": "globex-prod", "customer": "Globex Health", "region": "eu-west-1"},
]


def t(base: datetime, minutes: float) -> datetime:
    return base + timedelta(minutes=minutes)


def hm(d: datetime) -> str:
    return d.strftime("%H:%M")


def iso(d: datetime) -> str:
    return d.strftime("%Y-%m-%dT%H:%M:%SZ")


def series(now: datetime, minutes: int, period: int, fn, seed: int) -> list[list]:
    rnd = random.Random(seed)
    pts = []
    for i in range(minutes // period, -1, -1):
        at = now - timedelta(minutes=i * period)
        pts.append([hm(at), round(max(0.0, fn(-i * period, rnd)), 2)])
    return pts


def ct(id_: str, when: datetime, event: str, source: str, actor: str, resources: list[str], request: dict | None = None) -> dict:
    return {"id": id_, "time": iso(when), "event": event, "source": source, "actor": actor, "resources": resources, "request": request}


def noise(acct: str, now: datetime) -> list[dict]:
    return [
        ct("a1f0-noise-1", t(now, -95), "TagResource", "lambda.amazonaws.com", f"arn:aws:iam::{acct}:user/finops-tagger", ["billing-report"], {"tags": {"cost-center": "cc-114"}}),
        ct("a1f0-noise-2", t(now, -61), "PutRetentionPolicy", "logs.amazonaws.com", f"arn:aws:iam::{acct}:role/platform-automation", ["/aws/lambda/billing-report"], {"retentionInDays": 30}),
        ct("a1f0-noise-3", t(now, -12), "CreateLogStream", "logs.amazonaws.com", f"arn:aws:sts::{acct}:assumed-role/lambda-exec/billing-report", ["/aws/lambda/billing-report"], None),
    ]


def quiet(acct_id: str) -> dict:
    return {"alarms": {}, "metrics": [], "cloudtrail": [], "logs": {}, "resources": {}}


def logs(now: datetime, items: list[tuple[float, str, int]]) -> list[dict]:
    """items: (minutes offset of first occurrence, message template with {n}, count)"""
    out = []
    for start, msg, count in items:
        for k in range(count):
            at = t(now, start + k * (abs(start) / max(count, 1)) * 0.95)
            out.append({"timestamp": at.strftime("%H:%M:%S"), "message": msg.format(n=1000 + (k * 37) % 9000)})
    return sorted(out, key=lambda l: l["timestamp"])


def scenario(name: str, title: str, now: datetime, affected: str, alert: str, evidence: dict, expected: dict) -> dict:
    ev = {a["id"]: quiet(a["id"]) for a in ACCOUNTS}
    ev[affected] = evidence
    return {"name": name, "title": title, "now": iso(now), "accounts": ACCOUNTS, "alert": alert, "evidence": ev, "expected": expected}


def build() -> list[dict]:
    out = []

    # 1 — bad environment variable pushed by the deploy bot ---------------------------------------
    now = datetime(2026, 11, 26, 2, 52, tzinfo=timezone.utc)
    a = "111122223333"
    onset = -11  # errors start 11 min before "now"
    ev = {
        "alarms": {"checkout-api-errors": {
            "name": "checkout-api-errors", "state": "ALARM", "namespace": "AWS/Lambda", "metric": "Errors",
            "dimensions": {"FunctionName": "checkout-api"}, "threshold": 10, "comparison": "GreaterThanOrEqualToThreshold", "period_seconds": 60,
            "state_changed": iso(t(now, -9)), "reason": "Threshold Crossed: 3 datapoints [52.0, 61.0, 74.0] were >= 10.0",
            "history": [{"time": iso(t(now, -9)), "summary": "Alarm updated from OK to ALARM"}, {"time": iso(t(now, -2900)), "summary": "Alarm updated from ALARM to OK"}]}},
        "metrics": [
            {"namespace": "AWS/Lambda", "metric": "Errors", "dimensions": {"FunctionName": "checkout-api"}, "stat": "Sum", "period_minutes": 1, "threshold": 10,
             "points": series(now, 120, 1, lambda m, r: 0 if m < onset else 45 + 30 * r.random(), 1)},
            {"namespace": "AWS/Lambda", "metric": "Invocations", "dimensions": {"FunctionName": "checkout-api"}, "stat": "Sum", "period_minutes": 1,
             "points": series(now, 120, 1, lambda m, r: 80 + 15 * math.sin(m / 20) + 8 * r.random(), 2)},
            {"namespace": "AWS/Lambda", "metric": "Duration", "dimensions": {"FunctionName": "checkout-api"}, "stat": "Average", "period_minutes": 1,
             "points": series(now, 120, 1, lambda m, r: 180 + 30 * r.random() if m < onset else 2400 + 900 * r.random(), 3)},
            {"namespace": "AWS/Lambda", "metric": "Throttles", "dimensions": {"FunctionName": "checkout-api"}, "stat": "Sum", "period_minutes": 1,
             "points": series(now, 120, 1, lambda m, r: 0, 4)},
        ],
        "cloudtrail": noise(a, now) + [
            ct("7c2e9b10-1d4f-4f6e-9c1a-3b5d2e8f0a11", t(now, -13), "UpdateFunctionConfiguration20150331v2", "lambda.amazonaws.com",
               f"arn:aws:sts::{a}:assumed-role/github-deploy/deploy-bot", ["checkout-api"],
               {"functionName": "checkout-api", "environment": {"variables": {"DB_HOST": "orders-db-old.internal", "DB_NAME": "orders", "STRIPE_KEY": "***"}}}),
            ct("7c2e9b10-noise-4", t(now, -34), "PutObject", "s3.amazonaws.com", f"arn:aws:sts::{a}:assumed-role/github-deploy/deploy-bot", ["acme-static-assets"], {"key": "app.3f9c.js"}),
        ],
        "logs": {
            "/aws/lambda/checkout-api": logs(now, [
                (-60, "INFO order {n} confirmed", 20),
                (onset, "ERROR Error: getaddrinfo ENOTFOUND orders-db-old.internal at GetAddrInfoReqWrap.onlookup (dns.js:67)", 412),
                (onset + 1, "ERROR Task timed out after 6.00 seconds", 37),
            ]),
            "/aws/lambda/billing-report": logs(now, [(-30, "INFO report row {n} written", 12)]),
        },
        "resources": {
            "checkout-api": {"type": "lambda", "name": "checkout-api", "runtime": "nodejs22.x", "memory_mb": 512, "timeout_s": 6,
                             "last_modified": iso(t(now, -13)), "environment_keys": ["DB_HOST", "DB_NAME", "STRIPE_KEY"], "reserved_concurrency": None},
            "orders-db": {"type": "rds", "id": "orders-db", "class": "db.r6g.large", "engine": "postgres", "status": "available", "endpoint": "orders-db.internal"},
        },
    }
    out.append(scenario("bad-config-deploy", "Checkout errors after a config push", now, a,
                        "CloudWatch alarm 'checkout-api-errors' is in ALARM in account 111122223333 (acme-prod, Acme Retail): "
                        "Threshold Crossed: 3 datapoints [52.0, 61.0, 74.0] were >= 10.0.", ev,
                        {"change_event": "UpdateFunctionConfiguration20150331v2", "change_id": "7c2e9b10-1d4f-4f6e-9c1a-3b5d2e8f0a11",
                         "cause_any": [["db_host", "orders-db-old", "enotfound", "environment variable", "database host"]],
                         "severity": ["SEV1", "SEV2"]}))

    # 2 — reserved concurrency set too low; a red-herring deploy of another function --------------
    now = datetime(2026, 11, 26, 9, 14, tzinfo=timezone.utc)
    g = "777788889999"
    ev = {
        "alarms": {"patient-portal-5xx": {
            "name": "patient-portal-5xx", "state": "ALARM", "namespace": "AWS/ApiGateway", "metric": "5XXError",
            "dimensions": {"ApiName": "patient-portal"}, "threshold": 25, "comparison": "GreaterThanOrEqualToThreshold", "period_seconds": 300,
            "state_changed": iso(t(now, -4)), "reason": "Threshold Crossed: 1 datapoint [118.0] was >= 25.0", "history": []}},
        "metrics": [
            {"namespace": "AWS/ApiGateway", "metric": "5XXError", "dimensions": {"ApiName": "patient-portal"}, "stat": "Sum", "period_minutes": 5, "threshold": 25,
             "points": series(now, 180, 5, lambda m, r: 1 * r.random() if m < -15 else (m + 16) * 9 + 20 * r.random(), 5)},
            {"namespace": "AWS/ApiGateway", "metric": "Count", "dimensions": {"ApiName": "patient-portal"}, "stat": "Sum", "period_minutes": 5,
             "points": series(now, 180, 5, lambda m, r: 300 + max(0, 180 + m) * 4 + 30 * r.random(), 6)},
            {"namespace": "AWS/Lambda", "metric": "Throttles", "dimensions": {"FunctionName": "appointments-api"}, "stat": "Sum", "period_minutes": 5,
             "points": series(now, 180, 5, lambda m, r: 0 if m < -15 else (m + 16) * 9 + 18 * r.random(), 7)},
            {"namespace": "AWS/Lambda", "metric": "Errors", "dimensions": {"FunctionName": "appointments-api"}, "stat": "Sum", "period_minutes": 5,
             "points": series(now, 180, 5, lambda m, r: 1 if r.random() > 0.8 else 0, 8)},
            {"namespace": "AWS/Lambda", "metric": "ConcurrentExecutions", "dimensions": {"FunctionName": "appointments-api"}, "stat": "Maximum", "period_minutes": 5,
             "points": series(now, 180, 5, lambda m, r: min(5, 2 + max(0, 180 + m) / 30) if m > -72 else 2 + max(0, 180 + m) / 30, 9)},
        ],
        "cloudtrail": noise(g, now) + [
            ct("e41b-77aa-4c0d-b9de-2f6f2a1c9b02", t(now, -72), "PutFunctionConcurrency20171031", "lambda.amazonaws.com",
               f"arn:aws:iam::{g}:user/j.okafor", ["appointments-api"], {"functionName": "appointments-api", "reservedConcurrentExecutions": 5}),
            ct("e41b-red-herring", t(now, -9), "UpdateFunctionCode20150331v2", "lambda.amazonaws.com",
               f"arn:aws:sts::{g}:assumed-role/gitlab-ci/release", ["reports-worker"], {"functionName": "reports-worker", "s3Key": "reports-worker/1.8.2.zip"}),
            ct("e41b-noise-5", t(now, -40), "ConsoleLogin", "signin.amazonaws.com", f"arn:aws:iam::{g}:user/j.okafor", [], None),
        ],
        "logs": {
            "API-Gateway-Execution-Logs_patient-portal/prod": logs(now, [
                (-15, "(req-{n}) Lambda invocation failed with status: 429. Lambda request id: abc{n}", 190),
                (-15, "(req-{n}) Execution failed due to configuration error: Rate Exceeded.", 188),
                (-120, "(req-{n}) Method completed with status: 200", 40),
            ]),
            "/aws/lambda/appointments-api": logs(now, [(-120, "INFO GET /appointments 200 {n}ms", 60)]),
            "/aws/lambda/reports-worker": logs(now, [(-8, "INFO reports-worker 1.8.2 started", 3)]),
        },
        "resources": {
            "appointments-api": {"type": "lambda", "name": "appointments-api", "runtime": "python3.13", "memory_mb": 1024, "timeout_s": 10,
                                 "last_modified": iso(t(now, -4000)), "environment_keys": ["TABLE"], "reserved_concurrency": 5},
            "reports-worker": {"type": "lambda", "name": "reports-worker", "runtime": "python3.13", "memory_mb": 2048, "timeout_s": 900,
                               "last_modified": iso(t(now, -9)), "environment_keys": ["BUCKET"], "reserved_concurrency": None, "trigger": "SQS reports-queue (async)"},
        },
    }
    out.append(scenario("concurrency-throttle", "Patient portal 5xx during the morning ramp", now, g,
                        "CloudWatch alarm 'patient-portal-5xx' is in ALARM in account 777788889999 (globex-prod, Globex Health): "
                        "Threshold Crossed: 1 datapoint [118.0] was >= 25.0.", ev,
                        {"change_event": "PutFunctionConcurrency20171031", "change_id": "e41b-77aa-4c0d-b9de-2f6f2a1c9b02",
                         "cause_any": [["concurrency", "throttl"]], "not_blamed": "reports-worker",
                         "severity": ["SEV1", "SEV2"]}))

    # 3 — a release ships an unindexed query; RDS CPU is the symptom ------------------------------
    now = datetime(2026, 11, 27, 10, 41, tzinfo=timezone.utc)
    ev = {
        "alarms": {"orders-db-cpu-high": {
            "name": "orders-db-cpu-high", "state": "ALARM", "namespace": "AWS/RDS", "metric": "CPUUtilization",
            "dimensions": {"DBInstanceIdentifier": "orders-db"}, "threshold": 90, "comparison": "GreaterThanThreshold", "period_seconds": 300,
            "state_changed": iso(t(now, -16)), "reason": "Threshold Crossed: 3 datapoints [94.1, 97.8, 98.6] were > 90.0", "history": []}},
        "metrics": [
            {"namespace": "AWS/RDS", "metric": "CPUUtilization", "dimensions": {"DBInstanceIdentifier": "orders-db"}, "stat": "Average", "period_minutes": 5, "threshold": 90,
             "points": series(now, 180, 5, lambda m, r: 22 + 6 * r.random() if m < -28 else 93 + 5 * r.random(), 10)},
            {"namespace": "AWS/RDS", "metric": "DatabaseConnections", "dimensions": {"DBInstanceIdentifier": "orders-db"}, "stat": "Average", "period_minutes": 5,
             "points": series(now, 180, 5, lambda m, r: 48 + 6 * r.random(), 11)},
            {"namespace": "AWS/RDS", "metric": "ReadIOPS", "dimensions": {"DBInstanceIdentifier": "orders-db"}, "stat": "Average", "period_minutes": 5,
             "points": series(now, 180, 5, lambda m, r: 300 + 60 * r.random() if m < -28 else 5200 + 700 * r.random(), 12)},
        ],
        "cloudtrail": noise(a, now) + [
            ct("c9d1-0b2e-41aa-8e77-5d3a9f0c2b33", t(now, -31), "CreateDeployment", "codedeploy.amazonaws.com",
               f"arn:aws:sts::{a}:assumed-role/github-deploy/deploy-bot", ["orders-service"],
               {"applicationName": "orders-service", "deploymentGroupName": "prod", "revision": {"gitHubLocation": {"commitId": "9f3c2a1", "repository": "acme/orders-service"}}}),
            ct("c9d1-noise-6", t(now, -150), "ModifyDBParameterGroup", "rds.amazonaws.com", f"arn:aws:iam::{a}:user/dba.priya", ["orders-db-params"],
               {"parameters": [{"parameterName": "log_min_duration_statement", "parameterValue": "1000"}]}),
        ],
        "logs": {
            "/aws/rds/instance/orders-db/postgresql": logs(now, [
                (-28, "LOG:  duration: 4{n} ms  statement: SELECT * FROM orders WHERE lower(customer_email) = $1 ORDER BY created_at DESC", 260),
                (-27, "LOG:  temporary file: path \"base/pgsql_tmp/pgsql_tmp{n}\", size 18874368", 44),
            ]),
            "/ecs/orders-service": logs(now, [
                (-30, "INFO orders-service 2.14.0 (9f3c2a1) started: new feature 'find orders by email'", 2),
                (-28, "WARN slow query 4{n}ms in OrdersRepository.findByEmail", 230),
            ]),
        },
        "resources": {"orders-db": {"type": "rds", "id": "orders-db", "class": "db.r6g.large", "engine": "postgres 16.4", "status": "available",
                                    "indexes_on_orders": ["orders_pkey (id)", "orders_created_at_idx (created_at)", "orders_customer_id_idx (customer_id)"]}},
    }
    out.append(scenario("unindexed-query", "orders-db CPU pinned after a release", now, a,
                        "CloudWatch alarm 'orders-db-cpu-high' is in ALARM in account 111122223333 (acme-prod, Acme Retail): "
                        "Threshold Crossed: 3 datapoints [94.1, 97.8, 98.6] were > 90.0.", ev,
                        {"change_event": "CreateDeployment", "change_id": "c9d1-0b2e-41aa-8e77-5d3a9f0c2b33",
                         "cause_any": [["index", "full table scan", "seq scan", "unindexed", "findbyemail", "customer_email"]],
                         "severity": ["SEV2", "SEV3"]}))

    # 4 — disk filling slowly because debug logging was switched on yesterday ---------------------
    now = datetime(2026, 11, 27, 16, 5, tzinfo=timezone.utc)
    ev = {
        "alarms": {"ehr-sync-disk-90": {
            "name": "ehr-sync-disk-90", "state": "ALARM", "namespace": "CWAgent", "metric": "disk_used_percent",
            "dimensions": {"InstanceId": "i-0b7d2c41e9a5f3e10", "path": "/"}, "threshold": 90, "comparison": "GreaterThanOrEqualToThreshold", "period_seconds": 300,
            "state_changed": iso(t(now, -7)), "reason": "Threshold Crossed: 1 datapoint [90.4] was >= 90.0", "history": []}},
        "metrics": [
            {"namespace": "CWAgent", "metric": "disk_used_percent", "dimensions": {"InstanceId": "i-0b7d2c41e9a5f3e10", "path": "/"}, "stat": "Average", "period_minutes": 60, "threshold": 90,
             "points": series(now, 1440, 60, lambda m, r: 41 + max(0, (m + 1180)) * 0.0435 + 0.2 * r.random(), 13)},
            {"namespace": "AWS/EC2", "metric": "CPUUtilization", "dimensions": {"InstanceId": "i-0b7d2c41e9a5f3e10"}, "stat": "Average", "period_minutes": 60,
             "points": series(now, 1440, 60, lambda m, r: 18 + 5 * r.random(), 14)},
        ],
        "cloudtrail": noise(g, now) + [
            ct("f00d-1c3e-4b6a-a1d2-7e8f9a0b1c44", t(now, -1180), "PutParameter", "ssm.amazonaws.com", f"arn:aws:iam::{g}:user/m.lindqvist",
               ["/ehr-sync/prod/LOG_LEVEL"], {"name": "/ehr-sync/prod/LOG_LEVEL", "value": "DEBUG", "overwrite": True}),
            ct("f00d-noise-7", t(now, -50), "StartSession", "ssm.amazonaws.com", f"arn:aws:iam::{g}:user/m.lindqvist", ["i-0b7d2c41e9a5f3e10"], None),
        ],
        "logs": {
            "/ehr-sync/prod/app": logs(now, [
                (-1180, "DEBUG hl7 frame {n} payload=<4 KB redacted> ack=AA", 300),
                (-1100, "INFO sync batch {n} complete", 40),
            ]),
            "/ehr-sync/prod/system": logs(now, [
                (-600, "logrotate: error: skipping \"/var/log/ehr-sync/app.log\" because parent directory has insecure permissions", 10),
            ]),
        },
        "resources": {"i-0b7d2c41e9a5f3e10": {"type": "ec2", "id": "i-0b7d2c41e9a5f3e10", "instance_type": "m6i.large", "state": "running",
                                              "root_volume_gb": 50, "tags": {"Name": "ehr-sync-prod", "Owner": "integration-team"}}},
    }
    out.append(scenario("disk-full", "EHR sync server disk at 90%", now, g,
                        "CloudWatch alarm 'ehr-sync-disk-90' is in ALARM in account 777788889999 (globex-prod, Globex Health): "
                        "Threshold Crossed: 1 datapoint [90.4] was >= 90.0 (InstanceId i-0b7d2c41e9a5f3e10, path /).", ev,
                        {"change_event": "PutParameter", "change_id": "f00d-1c3e-4b6a-a1d2-7e8f9a0b1c44",
                         "cause_any": [["debug", "log_level", "logging"], ["logrotate", "rotat", "log"]],
                         "severity": ["SEV2", "SEV3"]}))

    # 5 — expected behaviour: the nightly reindex job on staging -----------------------------------
    now = datetime(2026, 11, 28, 1, 12, tzinfo=timezone.utc)
    s = "444455556666"
    ev = {
        "alarms": {"search-staging-cpu": {
            "name": "search-staging-cpu", "state": "ALARM", "namespace": "AWS/EC2", "metric": "CPUUtilization",
            "dimensions": {"InstanceId": "i-05e1a9c7d3b2f6a48"}, "threshold": 85, "comparison": "GreaterThanThreshold", "period_seconds": 300,
            "state_changed": iso(t(now, -8)), "reason": "Threshold Crossed: 2 datapoints [96.2, 97.0] were > 85.0",
            "history": [{"time": iso(t(now, -1448)), "summary": "Alarm updated from ALARM to OK"}, {"time": iso(t(now, -1448 - 40)), "summary": "Alarm updated from OK to ALARM"},
                        {"time": iso(t(now, -2888)), "summary": "Alarm updated from ALARM to OK"}, {"time": iso(t(now, -2888 - 41)), "summary": "Alarm updated from OK to ALARM"}]}},
        "metrics": [
            {"namespace": "AWS/EC2", "metric": "CPUUtilization", "dimensions": {"InstanceId": "i-05e1a9c7d3b2f6a48"}, "stat": "Average", "period_minutes": 5, "threshold": 85,
             "points": series(now, 120, 5, lambda m, r: 7 + 3 * r.random() if m < -12 else 95 + 3 * r.random(), 15)},
        ],
        "cloudtrail": noise(s, now) + [
            ct("b7e2-noise-8", t(now, -12), "StartExecution", "states.amazonaws.com", f"arn:aws:sts::{s}:assumed-role/scheduler/nightly-reindex",
               ["nightly-reindex"], {"stateMachineArn": f"arn:aws:states:us-east-1:{s}:stateMachine:nightly-reindex", "input": "{\"index\":\"products\"}"}),
        ],
        "logs": {"/search/staging/reindex": logs(now, [(-12, "INFO nightly reindex of 'products': {n} of 48000 documents", 30)])},
        "resources": {"i-05e1a9c7d3b2f6a48": {"type": "ec2", "id": "i-05e1a9c7d3b2f6a48", "instance_type": "c6i.xlarge", "state": "running",
                                              "tags": {"Name": "search-staging", "Environment": "staging"},
                                              "schedules": ["EventBridge Scheduler 'nightly-reindex': cron(0 1 * * ? *) → Step Functions nightly-reindex (~40 min)"]}},
    }
    out.append(scenario("expected-batch", "Staging search CPU at 1am", now, s,
                        "CloudWatch alarm 'search-staging-cpu' is in ALARM in account 444455556666 (acme-staging, Acme Retail): "
                        "Threshold Crossed: 2 datapoints [96.2, 97.0] were > 85.0.", ev,
                        {"change_event": None, "allowed_trigger": "StartExecution",
                         "cause_any": [["nightly", "scheduled", "reindex"], ["expected", "routine", "scheduled", "no action", "not an incident"]],
                         "severity": ["SEV4"]}))

    # 6 — a Terraform bucket-policy change blocks the app ------------------------------------------
    now = datetime(2026, 11, 28, 11, 48, tzinfo=timezone.utc)
    ev = {
        "alarms": {"patient-docs-4xx": {
            "name": "patient-docs-4xx", "state": "ALARM", "namespace": "AWS/S3", "metric": "4xxErrors",
            "dimensions": {"BucketName": "globex-patient-docs", "FilterId": "EntireBucket"}, "threshold": 50, "comparison": "GreaterThanOrEqualToThreshold", "period_seconds": 300,
            "state_changed": iso(t(now, -6)), "reason": "Threshold Crossed: 1 datapoint [412.0] was >= 50.0", "history": []}},
        "metrics": [
            {"namespace": "AWS/S3", "metric": "4xxErrors", "dimensions": {"BucketName": "globex-patient-docs", "FilterId": "EntireBucket"}, "stat": "Sum", "period_minutes": 5, "threshold": 50,
             "points": series(now, 120, 5, lambda m, r: 2 * r.random() if m < -17 else 380 + 60 * r.random(), 16)},
            {"namespace": "AWS/S3", "metric": "GetRequests", "dimensions": {"BucketName": "globex-patient-docs", "FilterId": "EntireBucket"}, "stat": "Sum", "period_minutes": 5,
             "points": series(now, 120, 5, lambda m, r: 400 + 50 * r.random(), 17)},
        ],
        "cloudtrail": noise(g, now) + [
            ct("d3a4-55e1-4f2b-9c6d-8a7b6c5d4e55", t(now, -19), "PutBucketPolicy", "s3.amazonaws.com", f"arn:aws:sts::{g}:assumed-role/terraform-ci/apply-412",
               ["globex-patient-docs"], {"bucketName": "globex-patient-docs", "bucketPolicy": {"Statement": [
                   {"Sid": "DenyOutsideVpce", "Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": ["arn:aws:s3:::globex-patient-docs/*"],
                    "Condition": {"StringNotEquals": {"aws:SourceVpce": "vpce-0a1b2c3d4e5f60789"}}}]}}),
            ct("d3a4-noise-9", t(now, -19), "PutBucketTagging", "s3.amazonaws.com", f"arn:aws:sts::{g}:assumed-role/terraform-ci/apply-412", ["globex-patient-docs"], {"tags": {"compliance": "hipaa"}}),
        ],
        "logs": {
            "/ecs/docs-viewer": logs(now, [
                (-17, "ERROR S3 GetObject failed: AccessDenied: User: arn:aws:sts::777788889999:assumed-role/docs-viewer-task/{n} is not authorized to perform: s3:GetObject with an explicit deny in a resource-based policy", 340),
                (-90, "INFO served document {n}", 50),
            ]),
        },
        "resources": {"globex-patient-docs": {"type": "s3", "name": "globex-patient-docs", "versioning": "Enabled", "encryption": "aws:kms",
                                              "accessed_by": ["ECS service docs-viewer (subnets with NAT gateway; no S3 VPC endpoint in route tables)"],
                                              "vpc_endpoints_in_account": ["vpce-0f9e8d7c6b5a43210 (S3, attached to the analytics VPC only)"]}},
    }
    out.append(scenario("bucket-policy", "Patient documents failing to load", now, g,
                        "CloudWatch alarm 'patient-docs-4xx' is in ALARM in account 777788889999 (globex-prod, Globex Health): "
                        "Threshold Crossed: 1 datapoint [412.0] was >= 50.0 (bucket globex-patient-docs).", ev,
                        {"change_event": "PutBucketPolicy", "change_id": "d3a4-55e1-4f2b-9c6d-8a7b6c5d4e55",
                         "cause_any": [["bucket policy", "policy"], ["deny", "vpce", "vpc endpoint", "accessdenied"]],
                         "severity": ["SEV1", "SEV2"]}))
    return out


def build_holdout() -> list[dict]:
    """Two incidents written AFTER the prompt was tuned on the six above, to check the agent generalises."""
    out = []
    a = "111122223333"
    g = "777788889999"

    # H1 — an IAM policy detached from the app's role → 403s (sudden), among routine IAM noise
    now = datetime(2026, 11, 29, 14, 20, tzinfo=timezone.utc)
    ev = {
        "alarms": {"orders-api-4xx": {
            "name": "orders-api-4xx", "state": "ALARM", "namespace": "AWS/ApiGateway", "metric": "4XXError",
            "dimensions": {"ApiName": "orders-api"}, "threshold": 40, "comparison": "GreaterThanOrEqualToThreshold", "period_seconds": 300,
            "state_changed": iso(t(now, -5)), "reason": "Threshold Crossed: 1 datapoint [233.0] was >= 40.0", "history": []}},
        "metrics": [
            {"namespace": "AWS/ApiGateway", "metric": "4XXError", "dimensions": {"ApiName": "orders-api"}, "stat": "Sum", "period_minutes": 5, "threshold": 40,
             "points": series(now, 120, 5, lambda m, r: 3 * r.random() if m < -14 else 220 + 30 * r.random(), 21)},
            {"namespace": "AWS/Lambda", "metric": "Errors", "dimensions": {"FunctionName": "orders-api"}, "stat": "Sum", "period_minutes": 5,
             "points": series(now, 120, 5, lambda m, r: 0 if m < -14 else 210 + 25 * r.random(), 22)},
        ],
        "cloudtrail": noise(a, now) + [
            ct("9a11-detach-0001", t(now, -16), "DetachRolePolicy", "iam.amazonaws.com", f"arn:aws:iam::{a}:user/sec.audit.bot",
               ["orders-api-exec"], {"roleName": "orders-api-exec", "policyArn": f"arn:aws:iam::{a}:policy/orders-dynamodb-rw"}),
            ct("9a11-noise-a", t(now, -40), "CreateAccessKey", "iam.amazonaws.com", f"arn:aws:iam::{a}:user/ci-runner", ["ci-runner"], None),
            ct("9a11-noise-b", t(now, -16), "TagRole", "iam.amazonaws.com", f"arn:aws:iam::{a}:user/sec.audit.bot", ["orders-api-exec"], {"tags": {"reviewed": "2026-11-29"}}),
        ],
        "logs": {"/aws/lambda/orders-api": logs(now, [
            (-60, "INFO GET /orders/{n} 200", 30),
            (-14, "ERROR AccessDeniedException: User: arn:aws:sts::111122223333:assumed-role/orders-api-exec/orders-api is not authorized to perform: dynamodb:GetItem on resource: arn:aws:dynamodb:us-east-1:111122223333:table/orders", 260),
        ])},
        "resources": {"orders-api": {"type": "lambda", "name": "orders-api", "runtime": "python3.13", "role": "orders-api-exec",
                                     "last_modified": iso(t(now, -9000)), "environment_keys": ["TABLE"]}},
    }
    out.append(scenario("holdout-iam-detach", "Orders API returning 403s", now, a,
                        "CloudWatch alarm 'orders-api-4xx' is in ALARM in account 111122223333 (acme-prod, Acme Retail): "
                        "Threshold Crossed: 1 datapoint [233.0] was >= 40.0.", ev,
                        {"change_event": "DetachRolePolicy", "change_id": "9a11-detach-0001",
                         "cause_any": [["policy", "permission", "iam", "accessdenied", "not authorized"], ["dynamodb", "orders-dynamodb-rw", "detach"]],
                         "severity": ["SEV1", "SEV2"]}))

    # H2 — a memory leak shipped in a deploy 30 h ago: ECS memory climbs slowly until tasks get OOM-killed
    now = datetime(2026, 11, 29, 18, 40, tzinfo=timezone.utc)
    ev = {
        "alarms": {"claims-service-memory": {
            "name": "claims-service-memory", "state": "ALARM", "namespace": "AWS/ECS", "metric": "MemoryUtilization",
            "dimensions": {"ClusterName": "globex", "ServiceName": "claims-service"}, "threshold": 90, "comparison": "GreaterThanOrEqualToThreshold",
            "period_seconds": 300, "state_changed": iso(t(now, -6)), "reason": "Threshold Crossed: 2 datapoints [91.2, 92.0] were >= 90.0", "history": []}},
        "metrics": [
            {"namespace": "AWS/ECS", "metric": "MemoryUtilization", "dimensions": {"ClusterName": "globex", "ServiceName": "claims-service"}, "stat": "Average",
             "period_minutes": 60, "threshold": 90, "points": series(now, 2880, 60, lambda m, r: 38 + max(0, m + 1800) * 0.0297 + r.random(), 23)},
            {"namespace": "AWS/ECS", "metric": "CPUUtilization", "dimensions": {"ClusterName": "globex", "ServiceName": "claims-service"}, "stat": "Average",
             "period_minutes": 60, "points": series(now, 2880, 60, lambda m, r: 22 + 6 * r.random(), 24)},
        ],
        "cloudtrail": noise(g, now) + [
            ct("b2c3-deploy-0002", t(now, -1800), "UpdateService", "ecs.amazonaws.com", f"arn:aws:sts::{g}:assumed-role/gitlab-ci/release",
               ["claims-service"], {"cluster": "globex", "service": "claims-service", "taskDefinition": "claims-service:57"}),
            ct("b2c3-noise-c", t(now, -300), "UpdateService", "ecs.amazonaws.com", f"arn:aws:sts::{g}:assumed-role/autoscaling/scale",
               ["claims-service"], {"cluster": "globex", "service": "claims-service", "desiredCount": 4}),
        ],
        "logs": {"/ecs/claims-service": logs(now, [
            (-1800, "INFO claims-service 3.9.0 (task def 57) started: in-process document cache enabled", 2),
            (-600, "WARN heap {n} MB, document cache entries growing ({n} entries, no eviction configured)", 40),
            (-120, "ERROR task stopped: OutOfMemoryError: Container killed due to memory usage", 6),
        ])},
        "resources": {"claims-service": {"type": "ecs-service", "name": "claims-service", "task_definition": "claims-service:57", "memory_mb": 2048, "desired": 4}},
    }
    out.append(scenario("holdout-memory-leak", "Claims service memory climbing for a day", now, g,
                        "CloudWatch alarm 'claims-service-memory' is in ALARM in account 777788889999 (globex-prod, Globex Health): "
                        "Threshold Crossed: 2 datapoints [91.2, 92.0] were >= 90.0 (ECS service claims-service).", ev,
                        {"change_event": "UpdateService", "change_id": "b2c3-deploy-0002",
                         "cause_any": [["leak", "cache", "eviction", "growing"], ["3.9.0", "task definition 57", "claims-service:57", "deploy", "release"]],
                         "not_blamed": "desiredcount", "severity": ["SEV2", "SEV3"]}))
    return out


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    for s in build() + build_holdout():
        (OUT / f"{s['name']}.json").write_text(json.dumps(s, indent=1))
        print("wrote", s["name"])
