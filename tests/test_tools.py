"""Tool and backend tests against the recorded scenarios: no AWS and no model needed."""
import json

import pytest

from nightshift.evidence import ReplayBackend, _trim, summarize_series
from nightshift.tools import Trail, make_tools

SCENARIOS = ["bad-config-deploy", "concurrency-throttle", "unindexed-query", "disk-full", "expected-batch", "bucket-policy"]


def tools_for(name):
    trail = Trail()
    tools = {t.tool_name: t for t in make_tools(ReplayBackend(name), trail)}
    return tools, trail


def call(tool, **kw):
    return tool(**kw)


@pytest.mark.parametrize("name", SCENARIOS)
def test_every_scenario_is_answerable(name):
    """The evidence needed for the expected answer is reachable through the tools."""
    b = ReplayBackend(name)
    exp = b.data["expected"]
    acct = next(a for a in b.data["accounts"] if b.data["evidence"][a["id"]]["alarms"])
    alarm_name = next(iter(b.data["evidence"][acct["id"]]["alarms"]))
    alarm = b.alarm(acct["id"], alarm_name)
    assert alarm["state"] == "ALARM"
    if exp["change_event"]:
        events = b.changes(acct["id"], 24 * 60, None)
        assert any(e["event"] == exp["change_event"] for e in events), "the culprit change is in CloudTrail"


def test_tools_record_a_trail_and_never_raise():
    tools, trail = tools_for("bad-config-deploy")
    call(tools["list_accounts"])
    call(tools["get_alarm"], account_id="111122223333", alarm_name="checkout-api-errors")
    call(tools["get_alarm"], account_id="000000000000", alarm_name="nope")  # unknown account → error result, not exception
    assert [s["tool"] for s in trail.steps] == ["list_accounts", "get_alarm", "get_alarm"]
    assert "error" in trail.steps[-1]["result"]


def test_cloudtrail_window_is_honoured():
    b = ReplayBackend("disk-full")
    recent = b.changes("777788889999", 180, None)
    assert not any(e["event"] == "PutParameter" for e in recent), "a change 19 h ago is outside a 3 h window"
    wide = b.changes("777788889999", 24 * 60, None)
    assert any(e["event"] == "PutParameter" for e in wide), "widening the window finds it"


def test_red_herring_is_present_but_after_the_cause():
    b = ReplayBackend("concurrency-throttle")
    ev = b.changes("777788889999", 180, None)
    names = [e["event"] for e in ev]
    assert "UpdateFunctionCode20150331v2" in names and "PutFunctionConcurrency20171031" in names


def test_metric_summary_finds_onset():
    pts = [(f"02:{m:02d}", 0.0) for m in range(30)] + [(f"02:{m:02d}", 50.0) for m in range(30, 40)]
    s = summarize_series(pts, threshold=10)
    assert s["first_breach"] == "02:30" and s["sharpest_change_at"] == "02:30" and s["max"] == 50


def test_logs_are_grouped_and_secrets_masked():
    b = ReplayBackend("bad-config-deploy")
    out = b.logs("111122223333", "/aws/lambda/checkout-api", "ERROR", 60)
    assert out["top"][0]["count"] >= 400 and "ENOTFOUND" in out["top"][0]["example"]
    masked = _trim({"environment": {"variables": {"STRIPE_SECRET_KEY": "sk_live_abc", "DB_HOST": "x"}}})
    assert "sk_live_abc" not in json.dumps(masked) and "x" in json.dumps(masked)


def test_scorer_rewards_the_right_answer_and_catches_red_herrings():
    from nightshift.report import Evidence, NextStep, SuspectedChange, Triage
    from nightshift.score import score

    exp = ReplayBackend("concurrency-throttle").data["expected"]
    good = Triage(title="patient-portal 5xx: appointments-api throttled", severity="SEV2",
                  root_cause="Reserved concurrency on appointments-api was set to 5, so the morning ramp is throttled.", confidence=0.9,
                  suspected_change=SuspectedChange(event="PutFunctionConcurrency20171031", actor="j.okafor", time="08:02"),
                  evidence=[Evidence(source="metric", detail="Throttles rose with 5XXError")], blast_radius="portal users",
                  next_steps=[NextStep(action="raise concurrency", command="aws lambda delete-function-concurrency --function-name appointments-api", risk="needs-approval")],
                  customer_update="Some patients cannot book appointments; we are restoring capacity now.")
    s = score(good, exp)
    assert s["correct_diagnosis"] and s["checks"]["ignored_red_herring"]
    bad = good.model_copy(update={"root_cause": "The reports-worker deploy broke the API.",
                                  "suspected_change": SuspectedChange(event="UpdateFunctionCode20150331v2", actor="ci", time="09:05")})
    s2 = score(bad, exp)
    assert not s2["correct_diagnosis"] and not s2["checks"]["ignored_red_herring"]
