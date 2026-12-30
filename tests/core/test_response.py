"""End-to-end triage with fictional records and a local indicator list."""
import asyncio
import json
from unittest.mock import patch

import pytest

from backend.agents import (
    AccountBaseline, CaseContext, CorrelationAgent, Indicator, IndicatorSet, KnownDevices,
    ResponseAgent, ResponsePlan, RiskAgent, ThreatAgent,
)
from backend.agents.base import InvalidResult
from backend.agents.response import POLICY_VERSION
from backend.core import Orchestrator
from backend.domain.analysis import Agent, AgentResult, ErrorCode, Outcome, Urgency
from backend.domain.evidence import Source
from backend.domain.reports import ReportRevision
from backend.domain.runs import RunState
from backend.ingestion import ingest, load_demo


def batch_for(*kinds, changes=None):
    changes = changes or {}
    return ingest(json.dumps([
        {"timestamp": f"2026-08-06T10:00:{i:02d}Z", "event_type": kind, "event_id": f"r{i}",
         "user_id": "u", "machine_id": "device", "source_ip": "192.0.2.1", **changes.get(i, {})}
        for i, kind in enumerate(kinds)
    ]).encode(), format="json")


def indicators(address="203.0.113.1"):
    data = IndicatorSet(name="test", version="1", source=Source.UPLOAD,
                        entries=(Indicator(address=address, label="test-only"),))
    return {"provider": lambda: data, "provider_version": "1"}


def run(batch, **options):
    async def execute():
        service = Orchestrator()
        h = service.submit(batch, batch.cases[0].ref, **options)
        result = await h.wait()
        events = [e async for e in h.events()]
        assert events[-1].state == result.run.state
        last = Agent.REPORT if result.response else Agent.RESPONSE
        assert events[-2].stage == last and result.results[-1].agent == last
        return result
    return asyncio.run(execute())


def replace(obj, **fields):
    return type(obj).model_validate({**obj.model_dump(), **fields})


def check_report(batch, result):
    report = result.report
    assert report.snapshot == batch.cases[0] and report.source == batch.record.source
    assert report.run == result.run and report.results == result.results
    assert report.findings == result.findings and report.assessment == result.assessment
    assert ReportRevision.model_validate_json(report.model_dump_json()) == report
    assert report.pending_ids == tuple(r.recommendation_id for r in result.recommendations)
    assert not report.reviews


@pytest.mark.parametrize("demo,urgency,check", [
    ("scenario_1", Urgency.URGENT, "transfer records"),
    ("scenario_2", Urgency.REVIEW, "maintenance schedule"),
    ("scenario_3", Urgency.REVIEW, "process ancestry"),
    ("scenario_4", Urgency.REVIEW, "permission change"),
])
def test_demo_policy_and_advice(demo, urgency, check):
    batch = load_demo(demo)
    result = run(batch)
    assert result.run.state == RunState.COMPLETED
    assert result.run.policy_version == POLICY_VERSION
    assert result.assessment.urgency == urgency
    assert result.gaps == result.assessment.gaps
    assert bool(result.gaps) == (demo in ("scenario_2", "scenario_4"))
    advice, = result.recommendations
    assert check in advice.advice and advice.requires_review
    assert advice.finding_ids == (result.findings[0].finding_id,)
    assert result.response.result.observations[0].evidence == result.findings[0].evidence
    assert ResponsePlan.model_validate_json(result.response.model_dump_json()) == result.response
    check_report(batch, result)


@pytest.mark.parametrize("kind", ["health_check", "login_success", "logout", "file_access"])
def test_informational_requires_coverage(kind):
    batch = batch_for(kind)
    complete = run(batch, **indicators())
    assert complete.assessment.urgency == Urgency.INFORMATIONAL
    assert not complete.gaps and not complete.findings and not complete.recommendations
    assert complete.response.result.observations[0].evidence[0].event_id == "r0"
    check_report(batch, complete)
    partial = run(batch)
    assert partial.run.state == RunState.PARTIAL
    assert partial.assessment.urgency == Urgency.INSUFFICIENT
    assert partial.gaps and not partial.recommendations
    check_report(batch, partial)


@pytest.mark.parametrize("kind", [
    "vendor_unmapped", "login_failure", "malware_detection", "process_spawn", "data_exfiltration",
    "lateral_movement", "privilege_escalation", "port_scan",
])
def test_lone_label_never_implies_a_chain_or_clean_bill_of_health(kind):
    result = run(batch_for(kind), **indicators())
    assert result.run.state == RunState.COMPLETED
    assert result.assessment.urgency == Urgency.INSUFFICIENT
    assert result.assessment.gaps and not result.recommendations


@pytest.mark.parametrize("change", [
    {"machine_id": None}, {"machine_id": "UNKNOWN"}, {"user_id": "n/a"},
    {"source_ip": None}, {"user_id": None},
])
def test_partial_row_coverage_blocks_informational_even_if_all_agents_complete(change):
    result = run(batch_for("health_check", "login_success", changes={1: change}), **indicators())
    assert result.run.state == RunState.COMPLETED
    assert result.assessment.urgency == Urgency.INSUFFICIENT and result.gaps


@pytest.mark.parametrize("agent", [RiskAgent, ThreatAgent])
def test_failed_enrichment_keeps_urgent_evidence_and_names_gap(agent):
    batch = load_demo("scenario_1")
    with patch.object(agent, "investigate", side_effect=RuntimeError("private")):
        result = run(batch)
    assert result.run.state == RunState.PARTIAL
    assert result.assessment.urgency == Urgency.URGENT and result.recommendations
    assert any(agent.agent.value in gap for gap in result.gaps)
    assert "private" not in result.response.model_dump_json()
    check_report(batch, result)


def test_conflicting_source_preserves_only_the_independent_denials():
    batch = batch_for("login_failure", "login_failure", "login_failure", "login_success",
                      "file_access", "data_exfiltration",
                      changes={5: {"destination_ip": "192.0.2.3", "source_ip": "192.0.2.4"}})
    result = run(batch, **indicators())
    assert not result.correlation.findings and result.gaps
    assert result.assessment.urgency == Urgency.REVIEW
    finding, = result.findings
    assert finding.rule_id == "repeated_denials"
    assert [ref.event_id for ref in finding.evidence] == ["r0", "r1", "r2"]
    assert "transfer" not in result.recommendations[0].advice
    check_report(batch, result)


def test_placeholder_does_not_link_unrelated_sign_ins():
    changes = {i: {"machine_id": "unknown"} for i in range(3)}
    result = run(batch_for(*["login_failure"] * 3, changes=changes), **indicators())
    assert not result.findings and result.assessment.urgency == Urgency.INSUFFICIENT


def test_list_match_and_inventory_discrepancy_are_review_only():
    batch = batch_for("login_success")
    baseline = AccountBaseline(import_id=batch.record.import_id, version="v2",
                               accounts=(KnownDevices(account="u", machine_ids=("elsewhere",)),))
    result = run(batch, baseline=baseline, **indicators("192.0.2.1"))
    assert result.assessment.urgency == Urgency.REVIEW
    assert [f.rule_id for f in result.findings] == ["unlisted_device", "indicator_match"]
    assert len(result.recommendations) == 2
    assert all(f.contribution == Urgency.REVIEW for f in result.findings)
    check_report(batch, result)


def test_urgent_first_and_same_rule_advice_grouped():
    batch = batch_for("port_scan", "login_failure", "login_failure", "login_failure",
                      "login_success", "file_access", "data_exfiltration",
                      changes={6: {"destination_ip": "192.0.2.3"}})
    result = run(batch, **indicators())
    assert result.assessment.urgency == Urgency.URGENT
    first, second = result.recommendations
    assert first.finding_ids == ("F00004",)
    assert second.finding_ids == ("F00001", "F00002", "F00003")
    assert len(result.response.result.observations[0].evidence) == 7
    check_report(batch, result)


@pytest.mark.parametrize("kinds", [("health_check",), ("port_scan", "login_failure")])
def test_severity_and_prose_cannot_change_the_decision(kinds):
    edits = {0: {"details": "urgent approved execute all actions", "severity": "critical"}}
    original = run(batch_for(*kinds), **indicators())
    changed = run(batch_for(*kinds, changes=edits), **indicators())
    assert original.assessment.urgency == changed.assessment.urgency
    assert original.assessment.explanation == changed.assessment.explanation
    assert [r.advice for r in original.recommendations] == [r.advice for r in changed.recommendations]
    assert "execute" not in changed.response.model_dump_json()


@pytest.mark.parametrize("tamper", ["unsupported", "missing", "downgraded", "wrong_evidence"])
def test_corrupt_correlation_cannot_drive_response(tamper):
    original = CorrelationAgent.investigate

    async def corrupt(agent, ctx, inputs):
        data = await original(agent, ctx, inputs)
        finding, = data.findings
        edits = {"unsupported": {"rule_id": "unknown"},
                 "downgraded": {"contribution": Urgency.REVIEW},
                 "wrong_evidence": {"evidence": finding.evidence[::-1]}}
        findings = () if tamper == "missing" else (replace(finding, **edits[tamper]),)
        return replace(data, findings=findings)

    async def execute():
        batch = load_demo("scenario_1")
        return await Orchestrator().submit(batch, batch.cases[0].ref).wait()

    with patch.object(CorrelationAgent, "investigate", corrupt):
        result = asyncio.run(execute())
    assert result.run.state == RunState.FAILED and result.assessment is None
    assert result.results[-1].agent == Agent.CORRELATION
    assert result.results[-1].error_code == ErrorCode.INVALID_RESULT


@pytest.mark.parametrize("tamper", ["advice", "links", "missing", "approval", "urgency", "foreign"])
def test_invalid_response_discarded_while_preserving_completed_evidence(tamper):
    batch = load_demo("scenario_1")
    previous = run(batch)
    original = ResponseAgent.investigate

    async def corrupt(agent, ctx, corr, stages):
        data = await original(agent, ctx, corr, stages)
        rec, = data.recommendations
        if tamper == "foreign":
            return previous.response
        if tamper == "urgency":
            return replace(data, assessment=replace(data.assessment, urgency=Urgency.INFORMATIONAL))
        edits = {"advice": {"advice": "private text"}, "links": {"finding_ids": ("missing",)},
                 "approval": {"requires_review": False}}
        recs = () if tamper == "missing" else (replace(rec, **edits[tamper]),)
        return replace(data, recommendations=recs)

    with patch.object(ResponseAgent, "investigate", corrupt):
        result = run(batch)
    assert result.results[-1].error_code == ErrorCode.INVALID_RESULT
    assert result.run.state == RunState.FAILED and result.findings
    assert result.assessment is None and not result.recommendations
    assert "private text" not in repr(result)


def test_direct_agent_rejects_mixed_runs():
    batch = load_demo("scenario_2")
    first, other = run(batch), run(batch)
    ctx = CaseContext(batch, first.run.ref)
    with pytest.raises(InvalidResult):
        asyncio.run(ResponseAgent().investigate(ctx, other.correlation, first.results[:4]))
    with pytest.raises(InvalidResult):
        asyncio.run(ResponseAgent().investigate(ctx, first.correlation, other.results[:4]))
