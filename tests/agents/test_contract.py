import asyncio
from dataclasses import FrozenInstanceError
from datetime import UTC, datetime
from unittest.mock import patch

import pytest
from pydantic import ValidationError

from backend.agents import CaseContext, EndpointAgent, LogAgent, RiskAgent, ThreatAgent
from backend.agents.base import InvalidResult
from backend.domain.analysis import Agent, AgentResult, ErrorCode, Observation, Outcome, RiskAssessment, Urgency
from backend.domain.evidence import EvidenceRef
from backend.domain.reports import ReportRevision
from backend.domain.runs import InvestigationRun, RunRef, RunState
from backend.ingestion import DEMO_IDS, ingest, load_demo

AGENTS = (LogAgent, ThreatAgent, EndpointAgent, RiskAgent)


@pytest.mark.parametrize("demo", DEMO_IDS)
@pytest.mark.parametrize("specialist", AGENTS)
def test_each_demo_is_repeatable_and_fully_cited(demo, specialist, make_context, investigate):
    ctx = make_context(demo=demo)
    original = ctx.case.model_dump_json()
    agent = specialist()
    result = investigate(agent, ctx)
    assert result.outcome == Outcome.COMPLETED and result.error_code is None
    assert {ref for o in result.observations for ref in o.evidence} == {e.ref for e in ctx.case.events}
    assert result == investigate(agent, ctx)
    assert ctx.case.model_dump_json() == original


def test_wrong_import_or_future_snapshot_rejected():
    batch = load_demo()
    other = load_demo()
    ref = batch.cases[0].ref
    with pytest.raises(ValueError, match="does not belong"):
        CaseContext(other, RunRef(run_id="r", snapshot=ref))
    new = type(ref)(case_id=ref.case_id, import_id=ref.import_id, version=2)
    with pytest.raises(ValueError):
        CaseContext(batch, RunRef(run_id="r", snapshot=new))
    ctx = CaseContext(batch, RunRef(run_id="r", snapshot=ref))
    with pytest.raises(FrozenInstanceError):
        ctx.source = other.record.source
    with pytest.raises(TypeError):
        ctx._index[batch.cases[1].events[0].ref] = batch.cases[1].events[0]


def test_reject_foreign_and_nonexistent_references(make_context, investigate):
    ctx = make_context(demo="scenario_1")
    other = make_context(demo="scenario_1")
    signal = investigate(LogAgent(), ctx).observations[0].signal
    unknown = EvidenceRef(snapshot=ctx.case.ref, event_id="does-not-exist")
    for bad in (unknown, other.case.events[0].ref):
        observation = Observation(description="Invalid evidence", evidence=(bad,))
        with pytest.raises(InvalidResult):
            ctx.resolve(observation)
        case = ctx.case if bad == unknown else other.case
        altered = Observation(description="Altered timeline", signal=signal,
                              evidence=(bad,) + tuple(e.ref for e in case.events[1:]))
        with patch.object(LogAgent, "_observe", return_value=[altered]):
            result = investigate(LogAgent(), ctx)
        assert (result.outcome, result.error_code) == (Outcome.FAILED, ErrorCode.INVALID_RESULT)
        assert result.observations == ()


@pytest.mark.parametrize("specialist", AGENTS)
def test_unexpected_failure_discards_partial_observations(specialist, make_context, investigate):
    ctx = make_context(demo="scenario_1")
    agent = specialist()
    first = investigate(agent, ctx).observations[0]

    def failing(_):
        yield first
        raise RuntimeError("private backend message")

    with patch.object(agent, "_observe", side_effect=failing):
        result = investigate(agent, ctx)
    assert result.outcome == Outcome.FAILED
    assert result.error_code == ErrorCode.INTERNAL and result.observations == ()
    assert "private" not in result.model_dump_json()


@pytest.mark.parametrize("specialist", AGENTS)
def test_offline_demo(specialist, make_context):
    ctx = make_context(demo="scenario_3")

    async def run():
        # Windows asyncio creates a loopback socket pair when the loop starts.
        # Only intercept network calls during the investigation itself.
        with (patch("socket.socket.connect") as connect, patch("socket.getaddrinfo") as dns):
            result = await specialist().investigate(ctx)
            assert result.outcome == Outcome.COMPLETED
            assert result.agent == specialist.agent and result.run == ctx.run
            assert AgentResult.model_validate_json(result.model_dump_json()) == result
            for observation in result.observations:
                assert observation.signal is not None
                assert tuple(e.ref for e in ctx.resolve(observation)) == observation.evidence
            connect.assert_not_called()
            dns.assert_not_called()

    asyncio.run(run())


def test_concurrent_shared_instances_do_not_mix_cases():
    batch = load_demo()
    contexts = [CaseContext(batch, RunRef(run_id=f"r{i}", snapshot=c.ref))
                for i, c in enumerate(batch.cases)]

    async def run():
        for cls in AGENTS:
            agent = cls()
            results = await asyncio.gather(*(agent.investigate(c) for c in contexts))
            for ctx, result in zip(contexts, results, strict=True):
                assert result.outcome == Outcome.COMPLETED
                assert result.run == ctx.run
                assert all(ctx.resolve(obs) for obs in result.observations)
    asyncio.run(run())


def test_report_round_trip_keeps_real_specialist_signals(make_context, investigate):
    ctx = make_context(demo="scenario_1")
    now = datetime(2026, 8, 8, tzinfo=UTC)
    run = InvestigationRun(ref=ctx.run, rule_version="test", provider_version="test", queued_at=now)
    run = run.transition(RunState.RUNNING, now).transition(RunState.COMPLETED, now)
    specialists = tuple(investigate(cls(), ctx) for cls in AGENTS)
    # Stand-ins for later phases, only to validate the existing report contract.
    other = tuple(AgentResult(run=ctx.run, agent=a, outcome=Outcome.COMPLETED)
                  for a in (Agent.CORRELATION, Agent.RESPONSE, Agent.REPORT))
    report = ReportRevision(
        run=run, snapshot=ctx.case, results=specialists + other,
        assessment=RiskAssessment(run=ctx.run, urgency=Urgency.INSUFFICIENT,
                                  explanation="Test only", gaps=("Correlation not run",)),
    )
    restored = ReportRevision.model_validate_json(report.model_dump_json())
    assert restored == report
    assert restored.results[0].observations[0].signal.total == 6


def test_log_timeline_no_filter_no_50_row_cap():
    raw = (b"timestamp,event_type,user_id\n"
           + b"2026-08-06T14:20:00Z,new_event,user-a\n" * 9999
           + b"2026-08-06T14:19:00Z,login_failure,user-b\n")
    batch = ingest(raw, format="csv")
    ctx = CaseContext(batch, RunRef(run_id="large", snapshot=batch.cases[0].ref))
    result = asyncio.run(LogAgent().investigate(ctx))
    obs, = result.observations
    assert obs.signal.total == 10000 and obs.signal.start < obs.signal.end
    assert ctx.resolve(obs) == ctx.case.timeline
    assert ctx.resolve(obs)[0].row_number == 10000
    assert [(x.event_type, x.count) for x in obs.signal.counts] == [
        ("login_failure", 1), ("new_event", 9999)
    ]
    with pytest.raises(ValidationError):
        Observation(description="Truncated", signal=obs.signal, evidence=obs.evidence[:50])


def test_cancellation_is_not_a_failure_result(make_context):
    ctx = make_context(demo="scenario_2")
    with patch.object(LogAgent, "_observe", side_effect=asyncio.CancelledError()):
        with pytest.raises(asyncio.CancelledError):
            asyncio.run(LogAgent().investigate(ctx))


def test_same_entity_and_event_type_in_different_cases_do_not_mix(make_context, investigate):
    common = {"user_id": "u", "machine_id": "m", "event_type": "login_failure",
              "source_ip": "192.0.2.10"}
    rows = [{**common, "case_id": "one"}, {**common, "case_id": "two"},
            {**common, "case_id": "one"}]
    ctx = make_context(rows)
    assert len(ctx.case.events) == 2
    for cls in (LogAgent, EndpointAgent, RiskAgent):
        result = investigate(cls(), ctx)
        assert result.outcome == Outcome.COMPLETED
        assert {r.event_id for o in result.observations for r in o.evidence} == {"e1", "e3"}
        assert all(o.signal.kind != "account_factor" for o in result.observations)


def test_empty_or_unstructured_output_is_invalid(make_context, investigate):
    ctx = make_context(demo="scenario_3")
    obs = Observation(description="Unstructured", evidence=(ctx.case.events[0].ref,))
    for observations in ((), (obs,)):
        with patch.object(LogAgent, "_observe", return_value=observations):
            result = investigate(LogAgent(), ctx)
        assert result.error_code == ErrorCode.INVALID_RESULT and not result.observations


def test_partial_coverage_requires_an_explicit_gap(make_context, investigate):
    ctx = make_context(demo="scenario_2")
    account, gap = investigate(RiskAgent(), ctx).observations
    assert gap.signal.kind == "coverage_gap"
    with patch.object(RiskAgent, "_observe", return_value=(account,)):
        result = investigate(RiskAgent(), ctx)
    assert result.error_code == ErrorCode.INVALID_RESULT and not result.observations
