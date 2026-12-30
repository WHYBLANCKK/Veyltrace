"""Small fictional examples. No providers, application startup or user logs."""
from datetime import UTC, datetime, timedelta

import pytest

from backend.domain.analysis import Agent, AgentResult, Finding, Outcome, RiskAssessment, Urgency
from backend.domain.evidence import CaseSnapshot, EvidenceRef, SecurityEvent, SnapshotRef
from backend.domain.reports import Decision, Recommendation, ReportRevision, Review
from backend.domain.runs import InvestigationRun, RunRef, RunState


@pytest.fixture
def now():
    return datetime(2026, 8, 6, 15, 0, tzinfo=UTC)


@pytest.fixture
def scope():
    return SnapshotRef(import_id="import-1", case_id="case-1", version=1)


@pytest.fixture
def event(now, scope):
    return SecurityEvent(
        ref=EvidenceRef(snapshot=scope, event_id="D2"),
        row_number=2,
        timestamp=now - timedelta(minutes=1),
        event_type="login_failure",
        user_id="admin",
        source_ip="198.51.100.23",
        machine_id="SRV-DB-001",
    )


@pytest.fixture
def snapshot(event, scope):
    earlier = SecurityEvent(
        ref=EvidenceRef(snapshot=scope, event_id="D1"),
        row_number=1,
        timestamp=event.timestamp - timedelta(seconds=34),
        event_type="port_scan",
        source_ip=event.source_ip,
        machine_id=event.machine_id,
    )
    return CaseSnapshot(ref=scope, external_case_key="db-01", events=(event, earlier))


@pytest.fixture
def queued(now, scope):
    return InvestigationRun(
        ref=RunRef(snapshot=scope, run_id="run-1"),
        rule_version="rules-1",
        provider_version="local-1",
        queued_at=now,
    )


@pytest.fixture
def running(queued, now):
    return queued.transition(RunState.RUNNING, now)


@pytest.fixture
def report(running, snapshot, now):
    ref = running.ref
    finding = Finding(
        run=ref,
        finding_id="F1",
        rule_id="denied-after-probe",
        evidence=tuple(e.ref for e in snapshot.timeline),
        observation="A service scan preceded a denied sign-in by 34 seconds.",
        interpretation="The events share a source and a server.",
        limitation="Successful access is unconfirmed.",
        contribution=Urgency.REVIEW,
    )
    return ReportRevision(
        run=running.transition(RunState.COMPLETED, now),
        snapshot=snapshot,
        results=tuple(
            AgentResult(run=ref, agent=a, outcome=Outcome.COMPLETED) for a in Agent
        ),
        assessment=RiskAssessment(
            run=ref, urgency=Urgency.REVIEW, explanation="Review related source activity."
        ),
        findings=(finding,),
        recommendations=(
            Recommendation(
                run=ref,
                recommendation_id="R1",
                finding_ids=("F1",),
                advice="Compare the source with the maintenance schedule.",
                requires_review=True,
            ),
        ),
    )


@pytest.fixture
def review(now, queued):
    return Review(
        run=queued.ref,
        recommendation_id="R1",
        decision=Decision.APPROVED,
        reviewed_at=now + timedelta(minutes=1),
        note="Owner confirmed.",
    )


@pytest.fixture
def change():
    """Revalidate a modified Python value, including any nested scope references."""
    def build(model, **fields):
        return type(model).model_validate({**model.model_dump(), **fields})
    return build
