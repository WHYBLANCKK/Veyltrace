"""Run in a fresh Python process. No OS or network settings are changed."""
import asyncio
import json
import sys
from datetime import UTC, datetime, timedelta

from backend.core import Orchestrator
from backend.exports import render
from backend.ingestion import ingest


def record(second, kind, key, device="srv-blue"):
    start = datetime(2026, 12, 1, tzinfo=UTC)
    return dict(timestamp=(start + timedelta(seconds=second)).isoformat(), event_type=kind,
                machine_id=device, source_ip="192.0.2.9", user_id="a42", event_id=key)


async def check(service, records, expected):
    batch = ingest(json.dumps(records).encode(), format="json")
    handle = service.submit(batch, batch.cases[0].ref)
    result = await handle.wait()
    assert result.report is not None
    assert [f.rule_id for f in result.findings] == expected
    if expected:
        assert [ref.event_id for ref in result.findings[0].evidence] == ["Efirst", "Elast"]
    for fmt in ("json", "markdown"):
        assert "Elast" in render(result.report, fmt)


async def main():
    attempts = []

    def block_network(name, args):
        if name in {"socket.connect", "socket.getaddrinfo", "socket.sendto", "socket.gethostbyname"}:
            attempts.append(name)
            raise RuntimeError("Offline check blocked " + name)

    sys.addaudithook(block_network)
    service = Orchestrator()
    try:
        noise = [record(i, "audit_record", f"log-{i}") for i in range(9998)]
        scan = record(10000, "port_scan", "Efirst")
        # Deliberately reverse the source rows to check timeline normalization.
        await check(service, [record(10034, "login_failure", "Elast"), *noise, scan], ["scan_denial"])
        await check(service, [scan, record(10034, "login_failure", "Elast", "srv-grey")], [])
        await check(service, [scan, record(10301, "login_failure", "Elast")], [])
        await check(service, [scan, record(10034, "failed_sign_in", "Elast")], [])
    finally:
        await service.close()
    assert not attempts, attempts
    print("PASS: 10,000 synthetic rows, three negative controls and both backend exports offline")


if __name__ == "__main__":
    asyncio.run(main())
