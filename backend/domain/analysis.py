"""Typed agent outcomes and cited conclusions. These types perform no analysis."""
from enum import StrEnum
from typing import Annotated, Self

from pydantic import AfterValidator, Field, model_validator

from .base import DomainModel, Identifier, Text, unique
from .evidence import EvidenceRef
from .runs import RunRef
from .signals import AccountActivity, DeviceActivity, Signal, Timeline


class Agent(StrEnum):
    # The eighth component, the orchestrator, owns the run itself.
    LOG = "log"
    THREAT = "threat"
    ENDPOINT = "endpoint"
    RISK = "risk"
    CORRELATION = "correlation"
    RESPONSE = "response"
    REPORT = "report"


CORE_AGENTS = frozenset({Agent.LOG, Agent.CORRELATION, Agent.RESPONSE, Agent.REPORT})


class Outcome(StrEnum):
    COMPLETED = "completed"
    UNAVAILABLE = "unavailable"
    TIMED_OUT = "timed_out"
    FAILED = "failed"


class ErrorCode(StrEnum):
    MISSING_INPUT = "missing_input"
    PROVIDER_UNAVAILABLE = "provider_unavailable"
    TIMEOUT = "timeout"
    INVALID_RESULT = "invalid_result"
    INTERNAL = "internal"


ERRORS = {
    Outcome.COMPLETED: {None},
    Outcome.UNAVAILABLE: {ErrorCode.MISSING_INPUT, ErrorCode.PROVIDER_UNAVAILABLE},
    Outcome.TIMED_OUT: {ErrorCode.TIMEOUT},
    Outcome.FAILED: {ErrorCode.INVALID_RESULT, ErrorCode.INTERNAL},
}


class Urgency(StrEnum):
    URGENT = "urgent"
    REVIEW = "review"
    INFORMATIONAL = "informational"
    INSUFFICIENT = "insufficient_evidence"


def _check_citations(refs: tuple[EvidenceRef, ...]) -> tuple[EvidenceRef, ...]:
    unique(refs, "evidence reference")
    if any(r.snapshot != refs[0].snapshot for r in refs):
        raise ValueError("Cannot mix evidence from different snapshots")
    return refs


Citations = Annotated[
    tuple[EvidenceRef, ...], Field(min_length=1), AfterValidator(_check_citations)
]


class Observation(DomainModel):
    description: Text
    evidence: Citations
    signal: Signal | None = None

    @model_validator(mode="after")
    def check_counts(self) -> Self:
        if isinstance(self.signal, (Timeline, AccountActivity, DeviceActivity)):
            if sum(item.count for item in self.signal.counts) != len(self.evidence):
                raise ValueError("Activity must cite every counted event")
        return self


class AgentResult(DomainModel):
    run: RunRef
    agent: Agent
    outcome: Outcome
    observations: tuple[Observation, ...] = ()
    missing_inputs: tuple[Identifier, ...] = ()
    error_code: ErrorCode | None = None

    @model_validator(mode="after")
    def check_outcome(self) -> Self:
        if self.error_code not in ERRORS[self.outcome]:
            raise ValueError("Outcome needs a compatible error code")
        if self.outcome != Outcome.COMPLETED and self.observations:
            raise ValueError("Unsuccessful agents cannot supply verified observations")
        unique(self.missing_inputs, "missing input")
        if self.outcome == Outcome.UNAVAILABLE and not self.missing_inputs:
            raise ValueError("Identify unavailable inputs")
        if self.outcome == Outcome.COMPLETED and self.missing_inputs:
            raise ValueError("Missing inputs must be reported as unavailable")
        if any(o.evidence[0].snapshot != self.run.snapshot for o in self.observations):
            raise ValueError("Observation from a different snapshot")
        return self


class Finding(DomainModel):
    run: RunRef
    finding_id: Identifier
    rule_id: Identifier
    evidence: Citations
    observation: Text
    interpretation: Text
    limitation: Text
    contribution: Urgency

    @model_validator(mode="after")
    def check_scope(self) -> Self:
        if self.evidence[0].snapshot != self.run.snapshot:
            raise ValueError("Finding from a different snapshot")
        if self.contribution == Urgency.INSUFFICIENT:
            raise ValueError("Record data gaps separately from findings")
        return self


class RiskAssessment(DomainModel):
    run: RunRef
    urgency: Urgency
    explanation: Text
    gaps: tuple[Text, ...] = ()

    @model_validator(mode="after")
    def check_coverage(self) -> Self:
        unique(self.gaps, "coverage gap")
        if self.urgency == Urgency.INSUFFICIENT and not self.gaps:
            raise ValueError("Explain what evidence is missing")
        if self.urgency == Urgency.INFORMATIONAL and self.gaps:
            raise ValueError("Informational status requires adequate coverage")
        return self
