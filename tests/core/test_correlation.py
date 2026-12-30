import asyncio
import json
from pathlib import Path

import pytest

from backend.agents import Indicator, IndicatorSet
from backend.core import Orchestrator
from backend.domain.analysis import Agent, ErrorCode, Outcome, Urgency
from backend.domain.evidence import Source
from backend.domain.runs import RunState
from backend.ingestion import ingest, load_demo


def execute(batch, index=0, **options):
    async def run():
        service = Orchestrator()
        return await service.submit(batch, batch.cases[index].ref, **options).wait()
    return asyncio.run(run())


def records(*types):
    return [dict(event_id=f"e{i}", user_id="u", machine_id="m", source_ip="192.0.2.1",
                 timestamp=f"2026-08-06T01:00:{i:02d}Z", event_type=kind)
            for i, kind in enumerate(types)]


def upload(rows):
    return ingest(json.dumps(rows).encode(), format="json")


def chain():
    rows = records(*(["login_failure"] * 3), "login_success", "file_access", "data_exfiltration")
    rows[-1]["destination_ip"] = "192.0.2.2"
    return rows


@pytest.mark.parametrize("demo,rule,ids", [
    ("scenario_1", "denials_access_transfer", ["E01", "E02", "E03", "E04", "E05", "E06"]),
    ("scenario_2", "scan_denial", ["E07", "E08"]),
    ("scenario_3", "alert_process", ["E09", "E10"]),
    ("scenario_4", "privilege_remote", ["E11", "E12"]),
])
def test_original_chains(demo, rule, ids):
    batch = load_demo(demo)
    result = execute(batch)
    assert result.run.state == RunState.COMPLETED
    assert [r.agent for r in result.results] == list(Agent)
    finding, = result.findings
    assert (finding.run, finding.rule_id) == (result.run.ref, rule)
    assert [ref.event_id for ref in finding.evidence] == ids
    assert result.correlation.result.observations[0].evidence == finding.evidence
    assert finding.limitation and finding.interpretation
    assert finding.contribution == (Urgency.URGENT if demo == "scenario_1" else Urgency.REVIEW)


@pytest.mark.parametrize("index", range(6))
def test_each_link_is_required(index):
    rows = chain()
    rows.pop(index)
    result = execute(upload(rows))
    assert not result.correlation.findings and result.run.state == RunState.PARTIAL
    assert result.assessment.urgency != Urgency.URGENT


@pytest.mark.parametrize("index,change", [
    (2, {"user_id": "other"}), (3, {"machine_id": "other"}),
    (4, {"source_ip": "192.0.2.3"}), (5, {"destination_ip": None}),
    (4, {"timestamp": "2026-08-06T01:00:03Z"}), (5, {"timestamp": "2026-08-06T01:10:01Z"}),
])
def test_contradictions_and_missing_fields_do_not_create_chains(index, change):
    rows = chain()
    rows[index].update(change)
    result = execute(upload(rows))
    assert not result.correlation.findings
    assert result.assessment.urgency != Urgency.URGENT
    obs, = result.correlation.result.observations
    assert obs.description in result.gaps and obs.evidence[0].event_id == "e5"


def test_order_free_text_severity_and_optional_intel_do_not_create_evidence():
    rows = chain()
    rows[-1]["timestamp"] = "2026-08-06T01:10:00Z"
    altered = [{**row, "severity": "low", "details": "nothing happened"} for row in rows[::-1]]
    for data in (rows, altered):
        result = execute(upload(data))
        assert result.run.state == RunState.PARTIAL
        assert result.results[1].outcome == Outcome.UNAVAILABLE
        finding, = result.findings
        assert finding.contribution == Urgency.URGENT
        assert [r.event_id for r in finding.evidence] == [f"e{i}" for i in range(6)]
        assert "indicator" not in finding.observation


@pytest.mark.parametrize("second,match", [
    ("01:05:00Z", True), ("01:05:00.000001Z", False),
    ("01:00:00Z", False), ("00:59:59Z", False),
])
def test_exact_scan_window(second, match):
    rows = records("port_scan", "login_failure")
    rows[1].update(timestamp=f"2026-08-06T{second}", user_id="different")
    result = execute(upload(rows))
    assert bool(result.findings) is match


@pytest.mark.parametrize("types,change", [
    (("port_scan", "login_failure"), {"machine_id": "n"}),
    (("port_scan", "login_failure"), {"source_ip": "192.0.2.2"}),
    (("malware_detection", "process_spawn"), {"machine_id": "n"}),
    (("privilege_escalation", "remote_login"), {"machine_id": "m"}),
    (("privilege_escalation", "lateral_movement"), {"machine_id": "n", "user_id": "v"}),
    (("privilege_escalation", "lateral_movement"), {"machine_id": "n", "source_ip": None}),
])
def test_unrelated_events_are_only_coverage_notes(types, change):
    rows = records(*types)
    rows[-1].update(change)
    result = execute(upload(rows))
    assert not result.findings and result.correlation.result.observations


def test_never_join_cases_or_placeholder_identities():
    rows = records("port_scan", "login_failure")
    batch = upload([{**row, "case_id": row["event_id"]} for row in rows])
    for i in range(2):
        assert not execute(batch, i).findings
    assert not execute(upload([{**r, "machine_id": "unknown"} for r in rows])).findings
    assert not execute(upload([{**r, "user_id": "-"} for r in chain()])).findings


def test_benign_control_and_missing_entities():
    result = execute(upload(records("health_check", "file_access", "login_success")))
    assert not result.findings and not result.correlation.result.observations
    data = [{**r, "source_ip": None, "machine_id": None} for r in records("custom")]
    result = execute(upload(data))
    assert len(result.correlation.gaps) == 2 and not result.findings


def test_same_result_for_json_csv_and_versioned_provider():
    indicators = IndicatorSet(name="test", source=Source.UPLOAD, version="v1",
                              entries=(Indicator(address="198.51.100.23", label="review"),))
    examples = Path(__file__).resolve().parents[2] / "docs/examples"
    for fmt in ("json", "csv"):
        batch = ingest((examples / f"database.{fmt}").read_bytes(), format=fmt)
        result = execute(batch, provider=lambda: indicators, provider_version="v1")
        assert result.run.state == RunState.COMPLETED and result.run.provider_version == "v1"
        finding, = result.findings
        assert "indicator" in finding.observation
        assert [r.event_id for r in finding.evidence] == ["D1", "D2"]
        mismatch = execute(batch, provider=lambda: indicators, provider_version="v2")
        assert mismatch.run.state == RunState.PARTIAL
        assert mismatch.results[1].error_code == ErrorCode.INVALID_RESULT
        assert "indicator" not in mismatch.findings[0].observation


def test_large_case_multiple_chains():
    batch = ingest(b"timestamp,event_type,machine_id,source_ip\n"
                   + b"2026-08-06T01:00:00Z,port_scan,m,192.0.2.1\n" * 5000
                   + b"2026-08-06T01:01:00Z,login_failure,m,192.0.2.1\n" * 5000, format="csv")
    result = execute(batch)
    assert len(result.findings) == len({f.finding_id for f in result.findings}) == 5000


@pytest.mark.parametrize("second", [
    {"machine_id": None, "hostname": "second"},
    {"machine_id": "other", "hostname": "SAME"},
    {"machine_id": "M"},
])
def test_ambiguous_device_alias_is_not_evidence_of_two_machines(second):
    rows = records("privilege_escalation", "remote_login")
    rows[0]["hostname"] = "same"
    rows[1].update(second)
    assert not execute(upload(rows)).findings


def test_same_time_success_breaks_denial_history_regardless_of_id():
    for identifier in ("a", "z"):
        rows = chain()
        rows.append({**rows[3], "event_id": identifier, "timestamp": rows[0]["timestamp"]})
        assert not execute(upload(rows)).correlation.findings


def test_multiple_independent_chains_and_reset():
    rows = chain()
    rows.extend([{**r, "event_id": f"x{i}", "machine_id": "n"}
                 for i, r in enumerate(records("port_scan", "login_failure"))])
    assert [f.rule_id for f in execute(upload(rows)).findings] == [
        "scan_denial", "denials_access_transfer",
    ]
    rows.append({**rows[3], "event_id": "reset", "timestamp": "2026-08-06T01:00:04.5Z"})
    assert [f.rule_id for f in execute(upload(rows)).correlation.findings] == ["scan_denial"]


def test_offline_workflow_with_a_failing_provider():
    def provider():
        raise OSError("private path")

    result = execute(upload(chain()), provider=provider, provider_version="inventory-1")
    assert result.run.state == RunState.PARTIAL
    assert result.results[1].error_code == ErrorCode.PROVIDER_UNAVAILABLE
    assert "private path" not in repr(result)
    assert result.findings[0].contribution == Urgency.URGENT
