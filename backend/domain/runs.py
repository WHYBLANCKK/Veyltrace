"""Run lifecycle. A retry is a new run, never a transition out of a terminal state."""
from datetime import datetime
from enum import StrEnum
from typing import Self

from pydantic import model_validator

from .base import DomainModel, Identifier, Instant
from .evidence import SnapshotRef


class RunState(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"
    CANCELLED = "cancelled"


class RunRef(DomainModel):
    run_id: Identifier
    snapshot: SnapshotRef


class InvestigationRun(DomainModel):
    ref: RunRef
    rule_version: Identifier
    provider_version: Identifier
    queued_at: Instant
    policy_version: Identifier | None = None
    state: RunState = RunState.QUEUED
    started_at: Instant | None = None
    finished_at: Instant | None = None

    @model_validator(mode="after")
    def check_times(self) -> Self:
        has_started = self.started_at is not None
        terminal = self.state not in (RunState.QUEUED, RunState.RUNNING)
        if self.state != RunState.CANCELLED and has_started != (self.state != RunState.QUEUED):
            raise ValueError("Start time does not match run state")
        if terminal != (self.finished_at is not None):
            raise ValueError("Finish time does not match run state")
        if self.started_at and self.started_at < self.queued_at:
            raise ValueError("Run started before it was queued")
        if self.finished_at and self.finished_at < (self.started_at or self.queued_at):
            raise ValueError("Finish time predates the run")
        return self

    def transition(self, target: RunState, at: datetime) -> Self:
        if not isinstance(target, RunState):
            raise TypeError("Expected a RunState")
        if self.state == RunState.QUEUED:
            allowed = (RunState.RUNNING, RunState.CANCELLED)
        elif self.state == RunState.RUNNING:
            allowed = (RunState.COMPLETED, RunState.PARTIAL, RunState.FAILED, RunState.CANCELLED)
        else:
            allowed = ()
        if target not in allowed:
            raise ValueError(f"Cannot transition from {self.state} to {target}")
        field = "started_at" if target == RunState.RUNNING else "finished_at"
        return type(self).model_validate({**self.model_dump(), "state": target, field: at})
