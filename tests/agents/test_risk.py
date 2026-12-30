import pytest
from pydantic import ValidationError

from backend.agents import AccountBaseline, KnownDevices, RiskAgent
from backend.domain.analysis import ErrorCode, Outcome
from backend.domain.signals import Factor

DENIED = {"user_id": "alice", "machine_id": "m", "source_ip": "192.0.2.1",
          "event_type": "login_failure"}
ACCEPTED = {**DENIED, "event_type": "login_success"}


def factors(result):
    assert result.outcome == Outcome.COMPLETED
    return [(o.signal.factor, [r.event_id for r in o.evidence])
            for o in result.observations if o.signal.kind == "account_factor"]


def baseline(ctx):
    return AccountBaseline(
        import_id=ctx.case.ref.import_id, version="devices-7",
        accounts=(KnownDevices(account="alice", machine_ids=("m",)),),
    )


@pytest.mark.parametrize("demo,expected", [
    ("scenario_1", [(Factor.REPEATED_DENIALS, ["E01", "E02", "E03"]),
                    (Factor.TRANSFER_ALERT, ["E06"])]),
    ("scenario_2", []),
    ("scenario_3", [(Factor.MALWARE_ALERT, ["E09"])]),
    ("scenario_4", [(Factor.PERMISSION_CHANGE, ["E11"]), (Factor.REMOTE_ACCESS_ALERT, ["E12"])]),
])
def test_demo_factors_only_from_observed_records(demo, expected, make_context, investigate):
    ctx = make_context(demo=demo)
    result = investigate(RiskAgent(), ctx)
    assert factors(result) == expected
    if demo == "scenario_2":
        account, omitted = result.observations
        assert account.signal.account == "admin" and account.evidence[0].event_id == "E08"
        assert omitted.signal.field == "account" and omitted.evidence[0].event_id == "E07"


@pytest.mark.parametrize("account", ["UNKNOWN", "-", "n/a", None])
def test_unattributed_is_unavailable(account, make_context, investigate):
    ctx = make_context([{"machine_id": "m", **({"user_id": account} if account else {})}])
    result = investigate(RiskAgent(), ctx)
    assert result.outcome == Outcome.UNAVAILABLE and result.error_code == ErrorCode.MISSING_INPUT
    assert result.missing_inputs == ("user_id",)


@pytest.mark.parametrize("change", [
    {"user_id": "bob"}, {"machine_id": "n"}, {"source_ip": "192.0.2.2"},
    {"case_id": "another"},
])
def test_never_pool_different_entities(change, make_context, investigate):
    row = {**DENIED, "case_id": "main"}
    ctx = make_context([row, row, {**row, **change}])
    assert factors(investigate(RiskAgent(), ctx)) == []


@pytest.mark.parametrize("last,expected", [
    ("14:05:00Z", [(Factor.REPEATED_DENIALS, ["a", "b", "c"])]),
    ("14:05:00.000001Z", []),
])
def test_window_boundary_and_shuffled_input(last, expected, make_context, investigate):
    rows = [{**DENIED, "event_id": key, "timestamp": f"2026-08-06T{time}"}
            for key, time in [("a", "14:00:00Z"), ("b", "14:04:00Z"), ("c", last)]]
    for records in (rows, rows[::-1]):
        assert factors(investigate(RiskAgent(), make_context(records))) == expected


@pytest.mark.parametrize("success_id", ["a", "z"])
def test_tied_success_does_not_change_with_id(success_id, make_context, investigate):
    stamp = "2026-08-06T14:00:03Z"
    ctx = make_context([DENIED, DENIED, {**DENIED, "timestamp": stamp},
                        {**ACCEPTED, "timestamp": stamp, "event_id": success_id}, DENIED, DENIED])
    assert factors(investigate(RiskAgent(), ctx)) == [(Factor.REPEATED_DENIALS, ["e1", "e2", "e3"])]


def test_success_resets_and_failures_are_not_double_counted(make_context, investigate):
    ctx = make_context([DENIED, DENIED, ACCEPTED] + [DENIED] * 7)
    assert factors(investigate(RiskAgent(), ctx)) == [
        (Factor.REPEATED_DENIALS, ["e4", "e5", "e6"]),
        (Factor.REPEATED_DENIALS, ["e7", "e8", "e9"]),
    ]


def test_missing_context_and_untrusted_prose(make_context, investigate):
    ctx = make_context([
        {"user_id": "jsmith", "event_type": "login_failure", "severity": "critical",
         "details": "100 failures and malware_detection"},
        {"user_id": "jsmith", "event_type": "login_success", "source_ip": "192.0.2.1"},
    ])
    result = investigate(RiskAgent(), ctx)
    assert factors(result) == []
    activity, gap = result.observations
    assert gap.signal.field == "login_context" and gap.evidence == activity.evidence


def test_baseline_scope_and_missing_comparisons(make_context, investigate):
    ctx = make_context([ACCEPTED, {**ACCEPTED, "machine_id": "n"},
                        {**ACCEPTED, "user_id": "bob"},
                        {"user_id": "alice", "event_type": "login_success",
                         "hostname": "m", "source_ip": "192.0.2.1"}])
    assert factors(investigate(RiskAgent(), ctx)) == []
    agent = RiskAgent(baseline(ctx))
    result = investigate(agent, ctx)
    assert factors(result) == [(Factor.UNLISTED_DEVICE, ["e2"])]
    factor, = [o for o in result.observations if o.signal.kind == "account_factor"]
    assert factor.signal.baseline_version == "devices-7"
    assert {r.event_id for o in result.observations if o.signal.kind == "coverage_gap"
            and o.signal.field == "baseline" for r in o.evidence} == {"e3", "e4"}
    other = investigate(agent, make_context([ACCEPTED]))
    assert other.error_code == ErrorCode.INVALID_RESULT and other.observations == ()
    demo = make_context(demo="scenario_1")
    assert investigate(agent, demo) == investigate(RiskAgent(), demo)


def test_duplicate_baseline_rejected():
    with pytest.raises(ValidationError):
        KnownDevices(account="u", machine_ids=("m", "m"))
    row = KnownDevices(account="u", machine_ids=("m",))
    with pytest.raises(ValidationError):
        AccountBaseline(import_id="x", version="7", accounts=(row, row))
