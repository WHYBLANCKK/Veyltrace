from ipaddress import ip_address, ip_network
import json
from pathlib import Path

import pytest

from backend.domain.evidence import Source
from backend.ingestion import DEMO_IDS, IngestionError, ingest, load_demo
from backend.ingestion.demo import _legacy_rows

LEGACY = Path(__file__).resolve().parents[2] / "data" / "mock_logs.json"
EXPECTED = {
    "scenario_1": ("E01", "E02", "E03", "E04", "E05", "E06"),
    "scenario_2": ("E07", "E08"),
    "scenario_3": ("E09", "E10"),
    "scenario_4": ("E11", "E12"),
}


def test_original_membership_keeps_each_original_observation_exactly_once():
    batch = load_demo()
    assert batch.record.source == Source.DEMO
    assert (batch.record.event_count, batch.record.case_count) == (12, 4)
    assert DEMO_IDS == tuple(EXPECTED)
    assert {c.external_case_key: tuple(e.ref.event_id for e in c.events)
            for c in batch.cases} == EXPECTED
    rows = json.loads(LEGACY.read_text(encoding="utf-8"))
    timeline = [e for c in batch.cases for e in c.timeline]
    networks = [ip_network(n) for n in ("192.0.2.0/24","198.51.100.0/24","203.0.113.0/24")]
    for raw, event in zip(rows, timeline, strict=True):
        assert event.timestamp.isoformat().replace("+00:00", "Z") == raw["timestamp"]
        assert event.machine_id == raw["machine_id"]
        assert event.hostname == raw["hostname"]
        assert event.event_type == raw["event_type"]
        assert event.source_severity == raw["severity"]
        assert event.user_id == (None if raw["user_id"] == "unknown" else raw["user_id"])
        assert any(ip_address(event.source_ip) in net for net in networks)
    assert len({e.machine_id for e in batch.cases[-1].events}) == 2
    assert [e.user_id for e in batch.cases[1].events] == [None, "admin"]


@pytest.mark.parametrize("identifier", DEMO_IDS)
def test_individual_demo_preserves_source_row_numbers(identifier):
    full = load_demo()
    sample = load_demo(identifier)
    target = next(c for c in full.cases if c.external_case_key == identifier)
    assert sample.record.case_count == 1
    assert sample.record.event_count == len(target.events)
    case, = sample.cases
    assert case.ref.import_id != target.ref.import_id
    assert [(e.ref.event_id,e.row_number) for e in case.timeline] == [
        (e.ref.event_id,e.row_number) for e in target.timeline
    ]


def test_reordering_original_fixture_cannot_reassign_events():
    rows = json.loads(LEGACY.read_text(encoding="utf-8"))
    assert list(_legacy_rows(rows[::-1]))[::-1] == list(_legacy_rows(rows))
    with pytest.raises(IngestionError, match="incomplete_demo"):
        list(_legacy_rows(rows[:-1]))
    with pytest.raises(IngestionError, match="unexpected_demo_record"):
        list(_legacy_rows(rows + [rows[0]]))


def test_uploaded_demo_like_rows_never_load_trusted_context():
    original = ingest(LEGACY.read_bytes(), format="json")
    assert original.record.source == Source.UPLOAD
    assert original.record.case_count == 1
    assert original.cases[0].external_case_key is None
    assert original.cases[0].events[6].user_id == "unknown"


def test_no_path_input_for_scenarios():
    with pytest.raises(IngestionError, match="unknown_demo"):
        load_demo("../data/mock_logs.json")


def test_curated_demo_destinations_are_separate_from_origin():
    cases = load_demo().cases
    for i, destination in [(0, "203.0.113.28"), (2, "203.0.113.60")]:
        event = cases[i].timeline[-1]
        assert event.destination_ip == destination
        assert event.source_ip != destination
        assert destination in event.details
        assert all(e.destination_ip is None for e in cases[i].timeline[:-1])
