"""Trusted legacy scenario adapter. Only the bundled fixture enters this path."""
from collections.abc import Iterable, Iterator
from importlib.resources import files

from backend.domain.evidence import ImportRecord, Source, ValidatedImport

from .errors import IngestionError
from .importer import _assemble
from .readers import Row, json_rows, read_text

# These keys identify specific original fixture records. No rules below apply to uploads.
# Changing the file order must not change a record's identity or case membership.
_MEMBERS = {
    ("2026-08-06T09:12:33Z", "login_failure"): ("scenario_1", "E01"),
    ("2026-08-06T09:12:45Z", "login_failure"): ("scenario_1", "E02"),
    ("2026-08-06T09:13:02Z", "login_failure"): ("scenario_1", "E03"),
    ("2026-08-06T09:14:18Z", "login_success"): ("scenario_1", "E04"),
    ("2026-08-06T09:15:44Z", "file_access"): ("scenario_1", "E05"),
    ("2026-08-06T09:16:01Z", "data_exfiltration"): ("scenario_1", "E06"),
    ("2026-08-06T14:22:11Z", "port_scan"): ("scenario_2", "E07"),
    ("2026-08-06T14:22:45Z", "login_failure"): ("scenario_2", "E08"),
    ("2026-08-06T14:23:12Z", "malware_detection"): ("scenario_3", "E09"),
    ("2026-08-06T14:24:00Z", "process_spawn"): ("scenario_3", "E10"),
    ("2026-08-06T18:45:33Z", "privilege_escalation"): ("scenario_4", "E11"),
    ("2026-08-06T18:46:15Z", "lateral_movement"): ("scenario_4", "E12"),
}
DEMO_IDS = tuple(dict.fromkeys(case for case, _ in _MEMBERS.values()))


def _legacy_rows(rows: Iterable[Row]) -> Iterator[Row]:
    seen = set()
    for number, row in enumerate(rows, start=1):
        key = (row["timestamp"], row["event_type"])
        if key not in _MEMBERS or key in seen:
            raise IngestionError("unexpected_demo_record", row=number)
        seen.add(key)
        case, identifier = _MEMBERS[key]
        result = dict(row, case_id=case, event_id=identifier)
        if result.get("user_id") == "unknown":
            result["user_id"] = None
        yield result
    if len(seen) != len(_MEMBERS):
        raise IngestionError("incomplete_demo")


def load_demo(scenario_id: str | None = None) -> ValidatedImport:
    """Load all demo cases or one allowlisted scenario, with fresh internal IDs."""
    if scenario_id is not None and scenario_id not in DEMO_IDS:
        raise IngestionError("unknown_demo")
    resource = files("backend.ingestion").joinpath("data", "demo.json")
    try:
        with resource.open("rb") as stream:
            text = read_text(stream)
    except OSError:
        raise IngestionError("demo_unavailable") from None
    batch = _assemble(_legacy_rows(json_rows(text)), Source.DEMO)
    if scenario_id is None:
        return batch
    # Select after validation to preserve row numbers in the original source.
    case = next(c for c in batch.cases if c.external_case_key == scenario_id)
    record = ImportRecord.model_validate({
        **batch.record.model_dump(), "case_count": 1, "event_count": len(case.events)
    })
    return ValidatedImport(record=record, cases=(case,))
