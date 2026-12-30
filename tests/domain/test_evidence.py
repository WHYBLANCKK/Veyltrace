import json
from datetime import UTC, datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from backend.domain.evidence import ImportRecord, Source, ValidatedImport


def test_ordered_without_mutating_original(snapshot, change):
    original = tuple(reversed(snapshot.events))
    snapshot = change(snapshot, events=original)
    assert [e.ref.event_id for e in original] == ["D2", "D1"]
    exported = json.loads(snapshot.model_dump_json())
    assert [e["ref"]["event_id"] for e in exported["events"]] == ["D1", "D2"]
    assert [e.ref.event_id for e in snapshot.timeline] == ["D1", "D2"]
    assert snapshot.timeline[0].user_id is None
    assert snapshot.timeline[1].timestamp - snapshot.timeline[0].timestamp == timedelta(seconds=34)


def test_utc_normalization_and_tie_break(change, snapshot):
    east = timezone(timedelta(hours=5, minutes=30))
    b, a = snapshot.events
    b = change(b, timestamp=a.timestamp.astimezone(east))
    assert b.timestamp.tzinfo == UTC and a.timestamp == b.timestamp
    assert change(snapshot, events=(a, b)).timeline == (b, a)


def test_unknown_event_and_ipv6_destination(change, event):
    new = change(event, event_type="vendor.other", source_ip=None, user_id=None,
                 machine_id=None, destination_ip="2001:0db8:0000::1")
    assert new.destination_ip == "2001:db8::1"
    assert new.source_ip is None


@pytest.mark.parametrize("changes", [
    {"row_number": 0}, {"row_number": True}, {"row_number": "1"},
    {"timestamp": datetime(2026, 1, 1)}, {"timestamp": 1000},
    {"timestamp": datetime.min.replace(tzinfo=timezone(timedelta(hours=2)))},
    {"user_id": "  "}, {"hostname": "hidden\nname"}, {"event_type": ""},
    {"user_id": None, "source_ip": None, "machine_id": None},
    {"source_ip": "999.200.1.1"}, {"destination_ip": "2001:db8::1%en1"},
    {"destination_ip": 17}, {"arbitrary": "value"},
])
def test_event_rejects_invalid_data(event, change, changes):
    with pytest.raises(ValidationError):
        change(event, **changes)


def test_error_string_does_not_echo_data(change, event):
    with pytest.raises(ValidationError) as exc:
        change(event, source_ip="DO-NOT-ECHO")
    assert "DO-NOT-ECHO" not in str(exc.value)


def test_snapshot_is_immutable(snapshot):
    with pytest.raises(ValidationError):
        snapshot.events[0].user_id = "different"
    with pytest.raises(TypeError):
        snapshot.events[0] = snapshot.events[1]
    with pytest.raises(TypeError):
        snapshot.model_copy(update={"events": ()})
    assert snapshot.model_copy(deep=True) == snapshot


@pytest.mark.parametrize("fields", [{"import_id": "other"}, {"case_id": "other"}, {"version": 2}])
def test_rejects_event_from_other_scope(change, snapshot, fields):
    with pytest.raises(ValidationError, match="different snapshot"):
        change(snapshot, ref=change(snapshot.ref, **fields))


def test_requires_unique_rows_and_ids(change, snapshot):
    a, b = snapshot.events
    with pytest.raises(ValidationError, match="Duplicate row"):
        change(snapshot, events=(a, change(b, row_number=a.row_number)))
    with pytest.raises(ValidationError, match="Duplicate event"):
        change(snapshot, events=(a, change(b, ref=a.ref)))


@pytest.mark.parametrize("bad", [(), [], None])
def test_empty_case_is_not_an_investigation(snapshot, change, bad):
    with pytest.raises(ValidationError):
        change(snapshot, events=bad)


@pytest.fixture
def record(now):
    return ImportRecord(import_id="import-1", source=Source.UPLOAD, schema_version=1,
                        received_at=now, case_count=1, event_count=2)


def test_import_roundtrip(record, snapshot):
    batch = ValidatedImport(record=record, cases=(snapshot,))
    assert ValidatedImport.model_validate_json(batch.model_dump_json()) == batch


@pytest.mark.parametrize("changes", [
    {"case_count": 3}, {"case_count": 0}, {"event_count": 10_001},
    {"event_count": 0}, {"schema_version": False}, {"source": "live"},
])
def test_metadata_bounds(change, record, changes):
    with pytest.raises(ValidationError):
        change(record, **changes)


def test_rejects_incomplete_partition(record, change, snapshot):
    with pytest.raises(ValidationError, match="counts"):
        ValidatedImport(record=change(record, event_count=3), cases=(snapshot,))
    with pytest.raises(ValidationError, match="another import"):
        ValidatedImport(record=change(record, import_id="elsewhere"), cases=(snapshot,))


def test_import_wide_uniqueness_and_key_consistency(record, snapshot, change):
    a, b = snapshot.events
    second = change(snapshot.ref, case_id="case-2")
    b = change(b, ref=change(b.ref, snapshot=second))
    one = change(snapshot, events=(a,))
    two = change(snapshot, ref=second, external_case_key="db-02", events=(b,))
    batch = ValidatedImport(record=change(record, case_count=2), cases=(one, two))
    for invalid in (
        change(two, external_case_key=None),
        change(two, external_case_key=one.external_case_key),
        change(two, events=(change(b, row_number=a.row_number),)),
        change(two, events=(change(b, ref=change(b.ref, event_id=a.ref.event_id)),)),
        one,
    ):
        with pytest.raises(ValidationError):
            change(batch, cases=(one, invalid))


@pytest.mark.parametrize("value", [
    "2026-08-06T14:22:11+00:60", "1230000000", 1230000000, "2026-08-06T14:22:11",
    "2026-08-06T14:22:11.1234567Z", "2026-08-06T14:22:11+24:00",
])
def test_json_cannot_infer_timezone_or_silently_truncate(event, value):
    row = event.model_dump(mode="json")
    row["timestamp"] = value
    with pytest.raises(ValidationError):
        type(event).model_validate_json(json.dumps(row))


def test_iso_timestamp_keeps_microseconds_and_converts_offset(event, change):
    parsed = change(event, timestamp="2026-08-06T19:52:11.123456+05:30")
    assert parsed.timestamp == datetime(2026, 8, 6, 14, 22, 11, 123456, tzinfo=UTC)


def test_import_limit_keeps_distinct_repeated_observations(event, record, snapshot, change):
    from backend.domain.evidence import MAX_RECORDS

    rows = tuple(
        change(event, ref=change(event.ref, event_id=f"evt-{n:05}"), row_number=n)
        for n in range(MAX_RECORDS, 0, -1)
    )
    case = change(snapshot, events=rows)
    batch = ValidatedImport(record=change(record, event_count=MAX_RECORDS), cases=(case,))
    ordered = batch.cases[0].timeline
    assert len(ordered) == MAX_RECORDS
    assert ordered[0].row_number == 1
    assert ordered[-1].row_number == MAX_RECORDS
    overflow = change(event, ref=change(event.ref, event_id="more"), row_number=MAX_RECORDS + 1)
    with pytest.raises(ValidationError, match="at most 10000"):
        change(snapshot, events=(*rows, overflow))
