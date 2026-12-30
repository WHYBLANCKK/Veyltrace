"""Assemble one fully validated import without persistence or side effects."""
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import BinaryIO, Literal
from uuid import uuid4

from pydantic import TypeAdapter, ValidationError

from backend.domain.base import Identifier
from backend.domain.evidence import (
    MAX_RECORDS,
    CaseSnapshot,
    EvidenceRef,
    ImportRecord,
    SecurityEvent,
    SnapshotRef,
    Source,
    ValidatedImport,
)

from .errors import IngestionError
from .readers import COLUMNS, Row, csv_rows, json_rows, read_text

_KEY = TypeAdapter(Identifier, config={"strict": True})
_ENTITIES = ("user_id", "machine_id", "hostname", "source_ip", "destination_ip")


def _external_key(value: str | None, number: int) -> str | None:
    if value is None:
        return None
    try:
        return _KEY.validate_python(value)
    except ValidationError:
        raise IngestionError("invalid_value", row=number, field="case_id") from None


def _event(row: Row, number: int, ref: SnapshotRef) -> SecurityEvent:
    fields = dict(row)
    fields.pop("case_id", None)
    identifier = fields.pop("event_id", None)
    if identifier is None:
        identifier = f"row-{number:05d}"
    if not any(fields.get(name) is not None for name in _ENTITIES):
        raise IngestionError("missing_entity", row=number, field="entity")
    try:
        return SecurityEvent(
            ref=EvidenceRef(snapshot=ref, event_id=identifier),
            row_number=number,
            source_severity=fields.pop("severity", None),
            **fields,
        )
    except ValidationError as exc:
        location = exc.errors(include_input=False, include_context=False)[0]["loc"]
        name = location[-1] if location else None
        if name == "source_severity":
            name = "severity"
        field = name if name in COLUMNS else None
        raise IngestionError("invalid_value", row=number, field=field) from None


def _assemble(rows: Iterable[Row], source: Source) -> ValidatedImport:
    import_id = uuid4().hex
    received = datetime.now(UTC)
    refs: dict[str | None, SnapshotRef] = {}
    groups: dict[str | None, list[SecurityEvent]] = {}
    seen_ids = set()
    for number, row in enumerate(rows, start=1):
        if number > MAX_RECORDS:
            raise IngestionError("too_many_records", row=number)
        key = _external_key(row.get("case_id"), number)
        if groups and (key is None) != (None in groups):
            raise IngestionError("mixed_grouping", row=number, field="case_id")
        if key not in groups:
            refs[key] = SnapshotRef(import_id=import_id, case_id=uuid4().hex, version=1)
            groups[key] = []
        event = _event(row, number, refs[key])
        if event.ref.event_id in seen_ids:
            raise IngestionError("duplicate_event_id", row=number, field="event_id")
        seen_ids.add(event.ref.event_id)
        groups[key].append(event)
    if not groups:
        raise IngestionError("no_records")

    return ValidatedImport(
        record=ImportRecord(
            import_id=import_id,
            received_at=received,
            schema_version=1,
            source=source,
            event_count=len(seen_ids),
            case_count=len(groups),
        ),
        cases=tuple(
            CaseSnapshot(ref=refs[key], external_case_key=key, events=tuple(group))
            for key, group in groups.items()
        ),
    )


def ingest(source: bytes | BinaryIO, *, format: Literal["json", "csv"]) -> ValidatedImport:
    """Validate the entire upload. Callers own the stream and any subsequent storage."""
    if format not in ("json", "csv"):
        raise IngestionError("unsupported_format")
    text = read_text(source)
    rows = json_rows(text) if format == "json" else csv_rows(text)
    return _assemble(rows, Source.UPLOAD)
