"""Read de-identified Loghub rows from checks/loghub.cjs. Never persist the cases."""
import asyncio
import json
import sys
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta

from backend.core import Orchestrator
from backend.ingestion import ingest

BASE = datetime(2000, 1, 1, tzinfo=UTC)


def record(key, seconds, event_type, user, address, host):
    event = dict(event_id=key, timestamp=(BASE + timedelta(seconds=seconds)).isoformat(),
                 event_type=event_type, machine_id=host)
    if user:
        event["user_id"] = f"account-{user}"
    if address:
        event["source_ip"] = f"192.0.2.{address}"
    return event


def baseline(rows):
    """Independent batch reference. Group attempts by principal and source on this server."""
    attempts = defaultdict(list)
    for i, (seconds, kind, user, addr) in enumerate(rows):
        if kind and user and addr:
            attempts[user, addr].append((seconds, i, kind))
    evidence = set()
    for group in attempts.values():
        ordered = sorted(group)
        cursor = 0
        while cursor + 2 < len(ordered):
            triple = ordered[cursor:cursor+3]
            if all(row[2] == 1 for row in triple) and triple[2][0] - triple[0][0] <= 300:
                evidence.update(f"E{row[1]:04}" for row in triple)
                cursor += 3
            else:
                cursor += 1
    return evidence


def controls():
    # Inject isolated known cases into the same noisy timeline. These are fictional.
    items = []
    for prefix, types in [
        ("A", ["port_scan", "login_failure"]),
        ("B", ["malware_detection", "process_spawn"]),
        ("C", ["privilege_escalation", "remote_login"]),
        ("D", ["login_failure"] * 3 + ["login_success", "file_access", "data_exfiltration"]),
    ]:
        for i, kind in enumerate(types):
            host = prefix if prefix != "C" else f"C{i}"
            item = record(f"{prefix}{i}", 20 + i * 10, kind, "fixture", 250, host)
            if kind == "data_exfiltration":
                item["destination_ip"] = "203.0.113.9"
            items.append(item)
    return items


async def evaluate(service, name, rows):
    assert len(rows) == 2000
    types = ("other_record", "login_failure", "login_success")
    records = [record(f"E{i:04}", seconds, types[kind], user, addr, name)
               for i, (seconds, kind, user, addr) in enumerate(rows)]
    expected = baseline(rows)
    assert expected, "No complete denial group in sample"
    for injected in (False, True):
        events = records + (controls() if injected else [])
        batch = ingest(json.dumps(events).encode(), format="json")
        result = await service.submit(batch, batch.cases[0].ref).wait()
        assert result.report and result.run.state == "partial"
        assert any("threat unavailable" in gap for gap in result.gaps)
        assert result.assessment.urgency == ("urgent" if injected else "review")
        wanted = {"repeated_denials": expected}
        if injected:
            for prefix, rule in zip("ABCD", ("scan_denial", "alert_process", "privilege_remote",
                                             "denials_access_transfer"), strict=True):
                wanted[rule] = {row["event_id"] for row in controls() if row["event_id"].startswith(prefix)}
        assert len(result.findings) == len(wanted)
        for finding in result.findings:
            actual = [ref.event_id for ref in finding.evidence]
            assert set(actual) == wanted[finding.rule_id] and len(actual) == len(set(actual))
    print(name, dict(Counter(r["event_type"] for r in records)),
          len(expected)//3, "denial groups,", len(expected), "citations, 4/4 injected chains")


async def main():
    samples = json.load(sys.stdin)
    service = Orchestrator()
    try:
        for name in ("OpenSSH", "Linux"):
            await evaluate(service, name, samples[name])
    finally:
        await service.close()


if __name__ == "__main__":
    asyncio.run(main())
