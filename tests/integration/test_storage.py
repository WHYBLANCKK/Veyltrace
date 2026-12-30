import asyncio
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

import pytest

from backend.agents import ReportAgent, RiskAgent
from backend.core import Orchestrator
from backend.domain.reports import Decision
from backend.ingestion import load_demo
from backend.storage.service import Service
from backend.storage.sqlite import Conflict, Missing, Store


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "cases.sqlite3")


def completed(store):
    cases = store.add(load_demo())["cases"]

    async def execute():
        service = Service(store)
        ids = await asyncio.gather(*(service.start(cases[0]["id"], "key") for _ in range(4)))
        assert len(set(ids)) == 1
        with pytest.raises(Conflict):
            await service.start(cases[1]["id"], "key")
        result = await service.wait(ids[0])
        assert result["state"] == "completed", result["reason"]
        assert [e["sequence"] for e in result["progress"]] == list(range(1, 18))
        await service.close()
        return ids[0]

    return asyncio.run(execute())


def test_restart_retry_and_delete(store):
    rid = completed(store)
    again = Store(store.path)
    assert again.interrupt() == 0
    report = again.report(rid)
    cid = report.snapshot.ref.case_id
    assert asyncio.run(Service(again).start(cid, "key")) == rid
    assert len(again.case(cid)["runs"]) == 1
    assert len(again.history(status="completed")["cases"]) == 1
    assert again.history(limit=2)["more"]
    assert len(again.progress(rid, 15)) == 2
    assert again.history(search="privilege")["cases"][0]["count"] == 2
    again.decide(rid, report.pending_ids[0], Decision.REJECTED)
    again.delete(report.snapshot.ref.import_id)
    with pytest.raises(Missing):
        again.run(rid)
    with again.connection() as db:
        for table in ("cases", "events", "runs", "stages", "findings", "citations", "progress",
                      "recommendations", "reports", "reviews"):
            assert db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == 0
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []


def test_restart_does_not_repeat_unfinished_runs(store):
    batch = load_demo()
    store.add(batch)

    async def reserve():
        coordinator = Orchestrator()
        handles = [coordinator.submit(batch, c.ref) for c in batch.cases[:2]]
        for i, h in enumerate(handles):
            store.reserve(h.run, str(i))
        store.record(await anext(handles[0].events(after=1)))
        await coordinator.close()
        return [h.run.ref.run_id for h in handles]

    active, queued = asyncio.run(reserve())
    with pytest.raises(Conflict):
        store.delete(batch.record.import_id)
    assert store.interrupt() == 2
    assert store.interrupt() == 0
    assert store.run(active)["state"] == "failed"
    assert store.run(queued)["state"] == "cancelled"
    assert all(store.run(rid)["reason"] == "interrupted" for rid in (active, queued))


def test_competing_reviews_and_immutable_revisions(store):
    rid = completed(store)
    first = store.report(rid)
    rec, = first.pending_ids

    def decide(decision):
        try:
            return store.decide(rid, rec, decision, "checked")
        except Conflict:
            return "conflict"

    with ThreadPoolExecutor(4) as pool:
        outcomes = list(pool.map(decide, [Decision.APPROVED, Decision.REJECTED] * 2))
    assert outcomes.count(2) == outcomes.count("conflict") == 2
    assert store.report(rid, 1) == first
    second = store.report(rid)
    assert second.revision == 2 and second.source == first.source
    assert store.decide(rid, rec, second.reviews[0].decision, "checked") == 2
    with pytest.raises(Conflict):
        store.decide(rid, rec, second.reviews[0].decision, "different")


def test_rollback_at_last_write(store):
    rid = completed(store)
    rec, = store.report(rid).pending_ids
    with store.connection(True) as db:
        db.execute("""CREATE TRIGGER stop BEFORE UPDATE OF revision ON runs
                      BEGIN SELECT RAISE(ABORT,'injected failure'); END""")
    with pytest.raises(sqlite3.IntegrityError):
        store.decide(rid, rec, Decision.APPROVED)
    assert store.report(rid).pending_ids == (rec,)
    with pytest.raises(Missing):
        store.report(rid, 2)
    with store.connection() as db:
        assert db.execute("SELECT count(*) FROM reviews").fetchone()[0] == 0


@pytest.mark.parametrize("broken", [RiskAgent, ReportAgent])
def test_optional_or_core_failure(store, broken):
    cid = store.add(load_demo("scenario_1"))["cases"][0]["id"]

    async def execute():
        service = Service(store)
        with patch.object(broken, "investigate", side_effect=RuntimeError("private")):
            result = await service.wait(await service.start(cid, "key"))
        await service.close()
        return result

    result = asyncio.run(execute())
    assert "private" not in repr(result)
    if broken == RiskAgent:
        assert result["state"] == "partial" and result["urgency"] == "urgent"
    else:
        assert result["state"] == "failed" and result["report"] is None
        assert result["findings"] and len(result["stages"]) == 7


def test_concurrent_independent_reviews_both_survive(store):
    from backend.ingestion import ingest
    rows = (b"timestamp,event_type,user_id,machine_id,source_ip\n"
            b"2026-08-01T00:00:00Z,port_scan,user1,m,192.0.2.2\n"
            b"2026-08-01T00:00:01Z,login_failure,user1,m,192.0.2.2\n"
            b"2026-08-01T00:00:02Z,malware_detection,user1,m,192.0.2.2\n"
            b"2026-08-01T00:00:03Z,process_spawn,user1,m,192.0.2.2\n")
    cid = store.add(ingest(rows, format="csv"))["cases"][0]["id"]

    async def run():
        service = Service(store)
        rid = await service.start(cid, "both")
        await service.wait(rid)
        await service.close()
        return rid

    rid = asyncio.run(run())
    ids = store.report(rid).pending_ids
    assert len(ids) == 2
    with ThreadPoolExecutor(2) as pool:
        revisions = list(pool.map(lambda rec: store.decide(rid, rec, Decision.APPROVED), ids))
    assert sorted(revisions) == [2, 3]
    assert [len(store.report(rid, version).pending_ids) for version in (1, 2, 3)] == [2, 1, 0]
