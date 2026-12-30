"""Evidence-checked immutable reports. Human review never invokes an action."""
from enum import StrEnum
from typing import Self

from pydantic import Field, model_validator

from .analysis import CORE_AGENTS, Agent, AgentResult, Finding, Outcome, RiskAssessment, Urgency
from .base import DomainModel, Identifier, Instant, Positive, Text, unique
from .evidence import CaseSnapshot, Source
from .runs import InvestigationRun, RunRef, RunState


class Recommendation(DomainModel):
    run: RunRef
    recommendation_id: Identifier
    finding_ids: tuple[Identifier, ...] = Field(min_length=1)
    advice: Text
    requires_review: bool

    @model_validator(mode="after")
    def check_links(self) -> Self:
        unique(self.finding_ids, "supporting finding")
        return self


class Decision(StrEnum):
    APPROVED = "approved"
    REJECTED = "rejected"


class Review(DomainModel):
    run: RunRef
    recommendation_id: Identifier
    decision: Decision
    reviewed_at: Instant
    note: Text | None = None


class ReviewConflict(ValueError):
    """The recommendation already has a different recorded decision or note."""


class ReportRevision(DomainModel):
    run: InvestigationRun
    snapshot: CaseSnapshot
    source: Source | None = None
    results: tuple[AgentResult, ...]
    assessment: RiskAssessment
    findings: tuple[Finding, ...] = ()
    recommendations: tuple[Recommendation, ...] = ()
    reviews: tuple[Review, ...] = ()
    revision: Positive = 1

    @model_validator(mode="after")
    def check_report(self) -> Self:
        if self.run.state not in (RunState.COMPLETED, RunState.PARTIAL):
            raise ValueError("Only completed or partial runs produce a report")
        if self.run.ref.snapshot != self.snapshot.ref:
            raise ValueError("Report snapshot does not match the run")
        for group in (self.results, self.findings, self.recommendations,
                      self.reviews, (self.assessment,)):
            if any(item.run != self.run.ref for item in group):
                raise ValueError("Cannot mix investigation runs")
        self._check_outcomes()
        self._check_evidence()
        self._check_reviews()
        return self

    def _check_outcomes(self) -> None:
        if unique((r.agent for r in self.results), "agent") != set(Agent):
            raise ValueError("Expected one result for each of the seven agents")
        missing = {r.agent for r in self.results if r.outcome != Outcome.COMPLETED}
        if missing & CORE_AGENTS:
            raise ValueError("Core stage failure precludes a successful report")
        if bool(missing) != (self.run.state == RunState.PARTIAL):
            raise ValueError("Run status does not match specialist outcomes")
        if missing and not self.assessment.gaps:
            raise ValueError("Partial reports must explain missing coverage")
        urgency = self.assessment.urgency
        contributions = {f.contribution for f in self.findings}
        if (Urgency.URGENT in contributions) != (urgency == Urgency.URGENT):
            raise ValueError("Urgent status and supporting findings must agree")
        if urgency == Urgency.INFORMATIONAL and Urgency.REVIEW in contributions:
            raise ValueError("Review findings cannot be labelled informational")
        if urgency == Urgency.REVIEW and Urgency.REVIEW not in contributions:
            raise ValueError("Review status requires a supporting finding")

    def _check_evidence(self) -> None:
        members = {e.ref for e in self.snapshot.events}
        for stage in self.results:
            for observation in stage.observations:
                if not members.issuperset(observation.evidence):
                    raise ValueError("Observation references unknown evidence")
        for finding in self.findings:
            if not members.issuperset(finding.evidence):
                raise ValueError("Finding references unknown evidence")
        known = unique((f.finding_id for f in self.findings), "finding ID")
        for recommendation in self.recommendations:
            if not known.issuperset(recommendation.finding_ids):
                raise ValueError("Recommendation references an unknown finding")

    def _check_reviews(self) -> None:
        unique((r.recommendation_id for r in self.recommendations), "recommendation ID")
        unique((r.recommendation_id for r in self.reviews), "review")
        if self.revision != 1 + len(self.reviews):
            raise ValueError("Expected one new revision per recorded review")
        reviewable = {r.recommendation_id for r in self.recommendations if r.requires_review}
        previous = self.run.finished_at
        for review in self.reviews:
            if review.recommendation_id not in reviewable:
                raise ValueError("No review requested for this recommendation")
            if previous is None or review.reviewed_at < previous:
                raise ValueError("Review time precedes the previous revision")
            previous = review.reviewed_at

    @property
    def pending_ids(self) -> tuple[str, ...]:
        decided = {r.recommendation_id for r in self.reviews}
        return tuple(r.recommendation_id for r in self.recommendations
                     if r.requires_review and r.recommendation_id not in decided)

    def record_review(self, review: Review) -> Self:
        """Identical retries retain the first timestamp and never add a revision."""
        if review.run != self.run.ref:
            raise ValueError("Review is for a different run")
        for previous in self.reviews:
            if previous.recommendation_id == review.recommendation_id:
                if (previous.decision, previous.note) == (review.decision, review.note):
                    return self
                raise ReviewConflict("Recommendation already reviewed")
        return type(self)(
            run=self.run, snapshot=self.snapshot, source=self.source, results=self.results,
            assessment=self.assessment, findings=self.findings,
            recommendations=self.recommendations, reviews=(*self.reviews, review),
            revision=self.revision + 1,
        )
