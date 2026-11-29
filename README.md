# 🌙 Nightshift

**An AI on-call engineer for AWS accounts.** When a CloudWatch alarm fires at 3 am, a **Strands agent on Amazon Bedrock** investigates the way a senior SRE would, using only **read-only** tools:
- reads the alarm and its metrics
- checks CloudTrail for what changed before it fired
- reads the error logs and describes the affected resource

Then it writes a structured triage report:
- **root cause**, with the evidence behind it
- the **suspected change**: who changed what, and when
- what it **ruled out**
- **severity** and **blast radius**
- **next steps** as reviewable AWS CLI commands, each labelled read-only, low or needs-approval
- a calm **customer update** a managed service provider can send

It never changes anything. It works across many customer accounts through a read-only role (`infra/readonly-role.yaml`).

> A portfolio project, built with Strands Agents, Amazon Bedrock (Claude Haiku 4.5), AWS Lambda, EventBridge, DynamoDB and SNS.

## Results: 24 real Bedrock runs, scored automatically

`scripts/eval.py` replays recorded incidents (`scenarios/`) through the live agent and grades each report against a hidden answer key (`src/nightshift/score.py`). The key checks whether the agent found the culprit change, named the real cause, got the severity right, ignored the red herring, and chose a safe first step.

| Incident | Trap | Correct (3 runs) |
|---|---|---|
| Checkout Lambda errors after a config push | routine CloudTrail noise | **3/3** |
| Patient-portal 5xx during the morning ramp | an unrelated deploy 9 min before the alarm | **3/3** |
| `orders-db` CPU pinned after a release | CPU is the symptom; the unindexed query is the cause | **3/3** |
| EHR server disk at 90% | the cause (`LOG_LEVEL=DEBUG`) was set 19 h earlier | **3/3** |
| Staging CPU at 1 am | it's the scheduled nightly job: SEV4, no culprit | **3/3** |
| Patient documents failing to load | the Terraform bucket policy plus a VPC endpoint mismatch | **3/3** |
| **Held out:** Orders API 403s | an IAM policy detached among IAM noise | **3/3** |
| **Held out:** claims-service memory climbing for a day | a leak shipped in a deploy 30 h earlier, plus a recent autoscaling red herring | **1/3** |

**Overall: 22 of 24 correct diagnoses. Median 16 s and 7 tool calls per triage, $0.035 each** (Claude Haiku 4.5 on Bedrock, us-east-1). Full per-run data: [`docs/eval.json`](docs/eval.json).

### How testing shaped it

| Version | Change | Score |
|---|---|---|
| v1 | first prompt | 15/18 on the six. It **failed disk-full 3 out of 3**: it read 2 h of a metric that had been climbing for 19 h, searched CloudTrail for 3 h filtered to the instance, and concluded "capacity issue". |
| v2 | the metric tool flags "rising across the whole window, the onset is earlier"; the prompt matches look-back windows to the problem (hours for sudden failures, 24–48 h for gradual ones) and warns against filtering CloudTrail by resource when the cause could be a parameter or policy | disk-full 3/3, but staging CPU dropped to 1/3 |
| v2 analysis | of the 2 staging misses, the **diagnosis was right** ("the nightly reindex, expected"); naming the scheduler's `StartExecution` as the trigger is correct, so **the answer key was wrong**, and was fixed. The **severity was genuinely wrong** (SEV3 for a staging box with no customer impact). | |
| v3 | severity rules: customer impact decides severity, non-production with no impact is SEV4, and expected behaviour gets alarm-tuning advice instead of a fix | 18/18 on the six |
| held out | two new incidents, written **after** tuning and never tuned on | 4/6 |

The held-out score is the honest generalisation number. The memory-leak misses (one run explained the leak without naming the deploy, another named the deploy without explaining the leak) are left in, not tuned away.

## How it works

```
CloudWatch alarm ─▶ EventBridge rule ─▶ Lambda: nightshift-triage
                                          │  Strands Agent (Bedrock: Claude Haiku 4.5)
                                          │    tools (read-only, every call recorded):
                                          │      list_accounts · get_alarm · get_metric ·
                                          │      recent_changes (CloudTrail) · search_logs · describe_resource
                                          │    via sts:AssumeRole → nightshift-readonly in the customer account
                                          ├─▶ DynamoDB: report + full evidence trail
                                          └─▶ SNS: "[SEV1] checkout-api failing: DB host misconfigured …"
Dashboard / API (FastAPI) ─▶ browse reports, replay recorded incidents, see every tool call the agent made
```

- **`src/nightshift/agent.py`:** the Strands `Agent` with `BedrockModel` and `structured_output_model=Triage` (`report.py`), so every report has the same validated shape.
- **`src/nightshift/evidence.py`:** one `Backend` interface with two implementations:
  - `LiveBackend`: boto3, `AssumeRole` with an `ExternalId`, secrets masked from CloudTrail request parameters
  - `ReplayBackend`: recorded incidents
- **`src/nightshift/tools.py`:** the six tools. They never raise: errors go back to the model, which adapts. Every call is recorded in a trail.
- **`src/nightshift/handler.py`:** the Lambda for EventBridge "CloudWatch Alarm State Change" events.
- **`infra/nightshift.yaml`:** Lambda (arm64, reserved concurrency 5, so an alarm storm can't run up an unbounded Bedrock bill), EventBridge rule, DynamoDB (encrypted, point-in-time recovery) and SNS.
- **`infra/readonly-role.yaml`:** the investigation role for each customer account. Deploy it as a StackSet. It allows only `Describe`, `Get`, `LookupEvents` and `FilterLogEvents` actions.

## Run it

```bash
uv sync
uv run pytest                                   # 12 tests, no AWS needed
aws configure                                   # an IAM user with Bedrock access, region us-east-1
uv run python scripts/eval.py --runs 3          # score the agent on all incidents
uv run uvicorn nightshift.api:app --port 8000   # dashboard → http://localhost:8000
```

Live triage against your own account (read-only): set `NIGHTSHIFT_LIVE=1`, then POST `/api/triage` with `{"alert": "...", "account_id": "..."}`.

**Deploy:**
```bash
./scripts/package_lambda.sh && aws s3 cp build/lambda.zip s3://<bucket>/nightshift/lambda.zip
aws cloudformation deploy --template-file infra/nightshift.yaml --stack-name nightshift \
  --capabilities CAPABILITY_NAMED_IAM --parameter-overrides CodeBucket=<bucket> NotifyEmail=<you@example.com>
```

## Limitations

- **Small, synthetic evaluation:** eight recorded incidents, built to resemble real ones, with no customer data. More held-out incidents would give a tighter generalisation estimate.
- **Six tools:** no X-Ray traces, no Cost Explorer, no Config history yet.
- **Advises only:** it proposes fixes but never applies them. That's deliberate.
- **Not run against a live production fleet:** the Lambda and CloudFormation are written and validated, but the evaluation uses replayed evidence.

## License

MIT
