"""Immutable evidence and explicit membership, separate from file parsing."""
from enum import StrEnum
from ipaddress import ip_address
from typing import Annotated, Self

from pydantic import AfterValidator, Field, field_validator, model_validator

from .base import DomainModel, Identifier, Instant, Positive, Text, unique

MAX_RECORDS = 10_000


def _ip(value: str) -> str:
    if "%" in value:
        raise ValueError("Expected an address without a zone identifier")
    try:
        return str(ip_address(value))
    except ValueError as exc:
        raise ValueError("Invalid IP address") from exc


Address = Annotated[str, AfterValidator(_ip)]


class Source(StrEnum):
    DEMO = "demo"
    UPLOAD = "upload"


class ImportRecord(DomainModel):
    import_id: Identifier
    source: Source
    schema_version: Positive
    received_at: Instant
    event_count: Positive = Field(le=MAX_RECORDS)
    case_count: Positive

    @model_validator(mode="after")
    def check_counts(self) -> Self:
        if self.case_count > self.event_count:
            raise ValueError("Every case must contain at least one event")
        return self


class SnapshotRef(DomainModel):
    import_id: Identifier
    case_id: Identifier
    version: Positive


class EvidenceRef(DomainModel):
    snapshot: SnapshotRef
    event_id: Identifier


class SecurityEvent(DomainModel):
    ref: EvidenceRef
    row_number: Positive
    timestamp: Instant
    event_type: Identifier
    user_id: Identifier | None = None
    machine_id: Identifier | None = None
    hostname: Identifier | None = None
    source_ip: Address | None = None
    destination_ip: Address | None = None
    source_severity: Identifier | None = None
    details: Text | None = None

    @model_validator(mode="after")
    def check_entity(self) -> Self:
        if not any((self.user_id, self.machine_id, self.hostname,
                    self.source_ip, self.destination_ip)):
            raise ValueError("An event must identify at least one observed entity")
        return self


class CaseSnapshot(DomainModel):
    ref: SnapshotRef
    external_case_key: Identifier | None = None
    events: tuple[SecurityEvent, ...] = Field(min_length=1, max_length=MAX_RECORDS)

    @field_validator("events")
    @classmethod
    def chronological(cls, events: tuple[SecurityEvent, ...]) -> tuple[SecurityEvent, ...]:
        # Stable display order for both JSON and Python. Ties do not imply causality.
        return tuple(sorted(events, key=lambda e: (e.timestamp, e.ref.event_id)))

    @model_validator(mode="after")
    def check_membership(self) -> Self:
        if any(e.ref.snapshot != self.ref for e in self.events):
            raise ValueError("Event belongs to a different snapshot")
        unique((e.ref.event_id for e in self.events), "event ID")
        unique((e.row_number for e in self.events), "row number")
        return self

    @property
    def timeline(self) -> tuple[SecurityEvent, ...]:
        return self.events


class ValidatedImport(DomainModel):
    record: ImportRecord
    cases: tuple[CaseSnapshot, ...] = Field(min_length=1, max_length=MAX_RECORDS)

    @model_validator(mode="after")
    def check_partition(self) -> Self:
        if (len(self.cases) != self.record.case_count
                or sum(len(c.events) for c in self.cases) != self.record.event_count):
            raise ValueError("Import counts disagree with case membership")
        if any(c.ref.import_id != self.record.import_id for c in self.cases):
            raise ValueError("Case belongs to another import")
        unique((c.ref.case_id for c in self.cases), "case ID")
        keys = unique((c.external_case_key for c in self.cases), "external case key")
        if None in keys and len(keys) > 1:
            raise ValueError("Cannot mix grouped and ungrouped records")
        unique((e.ref.event_id for c in self.cases for e in c.events), "event ID")
        unique((e.row_number for c in self.cases for e in c.events), "row number")
        return self
