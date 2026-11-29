# 🌙 Nightshift

An AI on-call engineer for AWS accounts. When a CloudWatch alarm fires, a **Strands agent on Amazon Bedrock**
investigates with **read-only** tools (alarm, metrics, CloudTrail changes, logs, resource config) and writes a
structured triage report: root cause with evidence, blast radius, severity, reviewable fix commands and a customer update.

Work in progress (portfolio project). Replay scenarios in `scenarios/` let it run without touching real infrastructure.
