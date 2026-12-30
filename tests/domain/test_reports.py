from datetime import timedelta

import pytest
from pydantic import ValidationError

from backend.domain.analysis import (
    CORE_AGENTS, Agent, AgentResult, ErrorCode, Observation, Outcome, Urgency,
)
from backend.domain.reports import Decision, ReportRevision, ReviewConflict
from backend.domain.runs import RunState


def test_report_round_trip_holds_all_events_and_original_revision(report, review):
    revision = report.record_review(review)
    assert revision.revision == 2
    assert revision.pending_ids == ()
    assert revision.reviews == (review,)
    assert report.pending_ids == ("R1",)
    assert report.revision == 1 and not report.reviews
    assert ReportRevision.model_validate_json(revision.model_dump_json()) == revision
    assert [e.ref for e in revision.snapshot.timeline] == list(report.findings[0].evidence)


@pytest.mark.parametrize("decision", tuple(Decision))
def test_decision_retries_keep_original_time(report, review, change, decision):
    decision_record = change(review, decision=decision)
    revised = report.record_review(decision_record)
    retry = change(decision_record, reviewed_at=review.reviewed_at + timedelta(minutes=1))
    assert revised.record_review(retry) is revised
    assert revised.reviews[0].reviewed_at == review.reviewed_at


def test_conflicts_cannot_rewrite_history(report, review, change):
    revised = report.record_review(review)
    with pytest.raises(ReviewConflict):
        revised.record_review(change(review, decision=Decision.REJECTED))
    with pytest.raises(ReviewConflict):
        revised.record_review(change(review, note="Changed after review"))
    with pytest.raises(ValidationError):
        change(revised, reviews=(review, review), revision=3)
    with pytest.raises(ValidationError):
        change(revised, revision=12)
    assert revised.reviews == (review,)


def test_review_order_and_scope(report, review, change):
    other = change(review.run, run_id="other")
    with pytest.raises(ValueError, match="different run"):
        report.record_review(change(review, run=other))
    with pytest.raises(ValidationError):
        report.record_review(change(review, recommendation_id="unknown"))
    with pytest.raises(ValidationError):
        report.record_review(change(review, reviewed_at=report.run.queued_at - timedelta(days=1)))
    with pytest.raises(ValidationError):
        change(review, decision="executed")
    info = change(report.recommendations[0], requires_review=False)
    advisory = change(report, recommendations=(info,))
    assert not advisory.pending_ids
    with pytest.raises(ValidationError):
        advisory.record_review(review)


def test_reviews_are_independent(report, review, change):
    r1 = report.recommendations[0]
    r2 = change(r1, recommendation_id="R2")
    pending = change(report, recommendations=(r1, r2))
    first = pending.record_review(review)
    assert first.pending_ids == ("R2",)
    second = change(review, recommendation_id="R2", decision=Decision.REJECTED)
    with pytest.raises(ValidationError):
        first.record_review(change(second, reviewed_at=report.run.finished_at))
    last = first.record_review(second)
    assert last.revision == 3 and not last.pending_ids
    assert last.record_review(review) is last


@pytest.mark.parametrize("changes", [
    {"case_id": "other"}, {"import_id": "other"}, {"version": 2},
])
def test_same_event_id_in_foreign_scope_is_not_evidence(report, change, changes):
    finding = report.findings[0]
    local = finding.evidence[0]
    other = change(local, snapshot=change(local.snapshot, **changes))
    with pytest.raises(ValidationError):
        change(finding, evidence=(other,))
    with pytest.raises(ValidationError):
        change(finding, evidence=(local, other))
    with pytest.raises(ValidationError):
        change(report.results[0], observations=(Observation(description="Other", evidence=(other,)),))


def test_bad_references_and_duplicates(report, change):
    f = report.findings[0]
    rec = report.recommendations[0]
    ref = f.evidence[0]
    ghost = change(ref, event_id="D404")
    for refs in [(), (ref, ref)]:
        with pytest.raises(ValidationError):
            change(f, evidence=refs)
    with pytest.raises(ValidationError, match="unknown evidence"):
        change(report, findings=(change(f, evidence=(ghost,)),))
    observation = Observation(description="Missing source record", evidence=(ghost,))
    stage = change(report.results[0], observations=(observation,))
    with pytest.raises(ValidationError, match="unknown evidence"):
        change(report, results=(stage, *report.results[1:]))
    with pytest.raises(ValidationError):
        change(report, recommendations=(change(rec, finding_ids=("unknown",)),))
    for bad in [(), ("F1", "F1")]:
        with pytest.raises(ValidationError):
            change(rec, finding_ids=bad)
    with pytest.raises(ValidationError):
        change(report, findings=(f, f))
    with pytest.raises(ValidationError):
        change(report, recommendations=(rec, rec))


def test_objects_from_another_run_cannot_be_attached(report, change):
    other_run = change(report.run.ref, run_id="retry")
    for key in ("findings", "results", "recommendations"):
        objects = getattr(report, key)
        altered = (change(objects[0], run=other_run), *objects[1:])
        with pytest.raises(ValidationError, match="mix investigation runs"):
            change(report, **{key: altered})
    with pytest.raises(ValidationError):
        change(report, assessment=change(report.assessment, run=other_run))


def test_agent_results_must_be_complete_and_distinct(report, change):
    with pytest.raises(ValidationError):
        change(report, results=report.results[1:])
    with pytest.raises(ValidationError):
        change(report, results=(*report.results, report.results[0]))


@pytest.mark.parametrize("state", [RunState.FAILED, RunState.CANCELLED])
def test_failed_or_cancelled_run_cannot_publish_report(report, running, change, now, state):
    with pytest.raises(ValidationError):
        change(report, run=running.transition(state, now))


def test_agent_outcomes_have_safe_error_semantics(queued, event):
    def result(outcome, code, **kwargs):
        return AgentResult(run=queued.ref, agent=Agent.THREAT, outcome=outcome,
                           error_code=code, **kwargs)
    obs = Observation(description="Address observed", evidence=(event.ref,))
    assert result(Outcome.COMPLETED, None, observations=(obs,)).observations == (obs,)
    assert result(Outcome.TIMED_OUT, ErrorCode.TIMEOUT).observations == ()
    missing = result(Outcome.UNAVAILABLE, ErrorCode.MISSING_INPUT,
                     missing_inputs=("destination_ip",))
    assert not missing.observations
    for outcome, code in [(Outcome.COMPLETED, ErrorCode.TIMEOUT),
                          (Outcome.UNAVAILABLE, ErrorCode.MISSING_INPUT),
                          (Outcome.TIMED_OUT, None), (Outcome.FAILED, None),
                          (Outcome.FAILED, "private exception text")]:
        with pytest.raises(ValidationError):
            result(outcome, code)
    with pytest.raises(ValidationError):
        result(Outcome.FAILED, ErrorCode.INTERNAL, observations=(obs,))
    with pytest.raises(ValidationError):
        result(Outcome.COMPLETED, None, missing_inputs=("user_id",))


@pytest.mark.parametrize("agent", tuple(Agent))
def test_partial_reports_only_for_optional_failures(report, change, agent):
    stages = tuple(
        change(r, outcome=Outcome.FAILED, error_code=ErrorCode.INTERNAL)
        if r.agent == agent else r for r in report.results
    )
    partial = change(report.run, state=RunState.PARTIAL)
    assessment = change(report.assessment, gaps=(f"{agent} unavailable",))
    with pytest.raises(ValidationError):
        change(report, results=stages)
    with pytest.raises(ValidationError):
        change(report, run=partial, results=stages)
    if agent in CORE_AGENTS:
        with pytest.raises(ValidationError, match="Core stage"):
            change(report, run=partial, results=stages, assessment=assessment)
    else:
        result = change(report, run=partial, results=stages, assessment=assessment)
        assert result.assessment.gaps == assessment.gaps
        urgent = change(report.findings[0], contribution=Urgency.URGENT)
        stronger = change(assessment, urgency=Urgency.URGENT)
        assert change(result, findings=(urgent,), assessment=stronger).run.state == RunState.PARTIAL


def test_risk_needs_support_and_visible_gaps(report, change):
    with pytest.raises(ValidationError):
        change(report.assessment, urgency=Urgency.INSUFFICIENT)
    with pytest.raises(ValidationError):
        change(report.assessment, urgency=Urgency.INFORMATIONAL, gaps=("No profile",))
    for urgency in (Urgency.URGENT, Urgency.INFORMATIONAL):
        with pytest.raises(ValidationError):
            change(report, assessment=change(report.assessment, urgency=urgency))
    with pytest.raises(ValidationError):
        change(report, findings=(), recommendations=())
    unknown = change(report.assessment, urgency=Urgency.INSUFFICIENT,
                     gaps=("No linked events",), explanation="Awaiting more evidence.")
    clean_run = change(report, findings=(), recommendations=(), assessment=unknown)
    assert clean_run.assessment.urgency == Urgency.INSUFFICIENT
    urgent = change(report.findings[0], contribution=Urgency.URGENT)
    with pytest.raises(ValidationError):
        change(report, findings=(urgent,), assessment=unknown)
