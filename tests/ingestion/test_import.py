"""Integration checks for both public upload formats and domain contracts."""
import csv
import io
import json
from pathlib import Path

import pytest

from backend.domain.evidence import Source, ValidatedImport
from backend.ingestion import IngestionError, ingest

ROOT = Path(__file__).resolve().parents[2]
ROW = {"timestamp": "2026-08-06T12:30:05Z", "event_type": "login_failure", "user_id": "user-a"}


def encode(rows, fmt):
    if fmt == "json":
        return json.dumps(rows).encode()
    out = io.StringIO(newline="")
    keys = dict.fromkeys(key for row in rows for key in row)
    writer = csv.DictWriter(out, fieldnames=list(keys))
    writer.writeheader()
    writer.writerows(rows)
    return out.getvalue().encode()


@pytest.fixture(params=["csv", "json"])
def fmt(request):
    return request.param


def facts(batch):
    return [
        (case.external_case_key,
         [(e.ref.event_id, e.model_dump(exclude={"ref"})) for e in case.events])
        for case in batch.cases
    ]


def test_documented_examples_agree_and_keep_distinct_import_identity():
    imports = []
    for fmt in ["csv", "json"]:
        with (ROOT / "docs" / "examples" / f"database.{fmt}").open("rb") as stream:
            batch = ingest(stream, format=fmt)
            assert not stream.closed
        assert ValidatedImport.model_validate_json(batch.model_dump_json()) == batch
        assert batch.record.source == Source.UPLOAD
        assert (batch.record.event_count, batch.record.case_count) == (2, 1)
        case, = batch.cases
        assert case.external_case_key == "db-01" and case.ref.case_id != "db-01"
        assert [e.ref.event_id for e in case.timeline] == ["D1", "D2"]
        assert [e.user_id for e in case.timeline] == [None, "admin"]
        imports.append(batch)
    one, two = imports
    assert facts(one) == facts(two)
    assert one.record.import_id != two.record.import_id
    assert one.cases[0].ref != two.cases[0].ref


def test_unkeyed_order_and_repeats(fmt):
    rows = [ROW, {**ROW, "timestamp":"2026-08-06T17:59:59.000001+05:30"}, ROW]
    parsed = ingest(encode(rows, fmt), format=fmt)
    case, = parsed.cases
    assert case.external_case_key is None
    assert [e.row_number for e in case.events] == [2, 1, 3]
    assert [e.ref.event_id for e in case.events] == ["row-00002", "row-00001", "row-00003"]
    assert case.events[0].timestamp.isoformat() == "2026-08-06T12:29:59.000001+00:00"


def test_interleaved_case_members_remain_separate_even_after_reordering(fmt):
    rows = [dict(ROW, case_id=c, event_id=i) for c, i in [("a","D2"),("b","D3"),("a","D1")]]
    for order in [rows, rows[::-1], rows[1:] + rows[:1]]:
        batch = ingest(encode(order, fmt), format=fmt)
        assert batch.record.case_count == 2
        assert {c.external_case_key: [e.ref.event_id for e in c.events] for c in batch.cases} == {
            "a": ["D1", "D2"], "b": ["D3"],
        }
        for case in batch.cases:
            assert all(e.ref.snapshot == case.ref for e in case.events)
            assert all(order[e.row_number-1]["event_id"] == e.ref.event_id for e in case.events)


def test_quoted_unicode_and_structured_network_roles(fmt):
    row = dict(ROW, user_id=None, source_ip="192.0.2.5", destination_ip="2001:db8:0::2",
               details='Service "A", टीम 3', event_type="vendor.custom", severity="notice")
    raw = b"\xef\xbb\xbf" + encode([row], fmt)
    e = ingest(raw, format=fmt).cases[0].events[0]
    assert e.source_ip == "192.0.2.5" and e.destination_ip == "2001:db8::2"
    assert e.user_id is None and e.details == row["details"]
    assert e.event_type == "vendor.custom" and e.source_severity == "notice"


def test_free_text_is_not_an_observed_entity(fmt):
    row = dict(ROW, user_id=None, details="Address mentioned: 203.0.113.20")
    with pytest.raises(IngestionError, match="missing_entity"):
        ingest(encode([row], fmt), format=fmt)
    row["user_id"] = "abc"
    assert ingest(encode([row], fmt), format=fmt).cases[0].events[0].destination_ip is None


@pytest.mark.parametrize("rows,code,field", [
    ([ROW, dict(ROW, case_id="two")], "mixed_grouping", "case_id"),
    ([dict(ROW, case_id="one"), ROW], "mixed_grouping", "case_id"),
    ([dict(ROW, case_id="a", event_id="a"), dict(ROW, case_id="b", event_id="a")],
     "duplicate_event_id", "event_id"),
    ([ROW, dict(ROW, event_id="row-00001")], "duplicate_event_id", "event_id"),
    ([dict(ROW, event_id="row-00002"), ROW], "duplicate_event_id", "event_id"),
    ([ROW, dict(ROW, user_id=" ")], "invalid_value", "user_id"),
    ([ROW, dict(ROW, destination_ip="bad_address")], "invalid_value", "destination_ip"),
    ([ROW, dict(ROW, source_ip="bad_address")], "invalid_value", "source_ip"),
    ([ROW, dict(ROW, timestamp="2026-08-06T12:30:05")], "invalid_value", "timestamp"),
    ([ROW, dict(ROW, timestamp="2026-02-29T12:30:05Z")], "invalid_value", "timestamp"),
    ([ROW, dict(ROW, event_type="\t")], "invalid_value", "event_type"),
    ([ROW, dict(ROW, case_id="x"*129)], "invalid_value", "case_id"),
    ([ROW, dict(ROW, event_id="x"*129)], "invalid_value", "event_id"),
    ([ROW, dict(ROW, severity=" ")], "invalid_value", "severity"),
    ([ROW, dict(ROW, details="x"*4097)], "invalid_value", "details"),
])
def test_late_errors_reject_the_whole_import_with_a_safe_location(fmt, rows, code, field):
    with pytest.raises(IngestionError) as exc:
        ingest(encode(rows, fmt), format=fmt)
    assert (exc.value.code, exc.value.row, exc.value.field) == (code, 2, field)
    assert "bad_address" not in str(exc.value)
    assert ingest(encode([ROW], fmt), format=fmt).record.event_count == 1


@pytest.mark.parametrize("key", ["import_id","source","row_number","ref","path","Secret-Example"])
def test_rejects_unknown_or_reserved_names_without_echoing_them(key, fmt):
    with pytest.raises(IngestionError) as exc:
        ingest(encode([{**ROW,key:"private-text"}], fmt), format=fmt)
    assert exc.value.code == "unknown_column"
    assert key not in str(exc.value) and "private-text" not in repr(exc.value)
