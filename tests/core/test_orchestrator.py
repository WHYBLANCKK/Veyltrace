import asyncio
from functools import wraps
from unittest.mock import patch

import pytest

from backend.agents import EndpointAgent, LogAgent, ReportAgent, ResponseAgent, RiskAgent, ThreatAgent
from backend.agents.base import Specialist
from backend.agents.correlation import CorrelationAgent
from backend.core import Orchestrator
from backend.domain.analysis import Agent, AgentResult, ErrorCode, Outcome
from backend.domain.runs import RunState
from backend.ingestion import load_demo


def scenario(test):
    @wraps(test)
    def wrapper(*args, **kwargs):
        async def bounded():
            async with asyncio.timeout(5):
                await test(*args, **kwargs)
        asyncio.run(bounded())
    return wrapper


def start(service, index=0):
    batch = load_demo()
    return service.submit(batch, batch.cases[index].ref)


async def history(handle, after=0):
    return [e async for e in handle.events(after)]


@scenario
async def test_concurrent_start_progress_reconnect_and_retry():
    entered = set()
    gate = asyncio.Event()
    original = Specialist.investigate

    async def barrier(agent, ctx):
        entered.add(agent.agent)
        if len(entered) == 4:
            gate.set()
        await gate.wait()
        return await original(agent, ctx)

    service = Orchestrator()
    batch = load_demo()
    with patch.object(Specialist, "investigate", barrier):
        h = service.submit(batch, batch.cases[0].ref)
        subscriber = asyncio.create_task(history(h))
        result = await h.wait()
        events = await subscriber
    assert result.run.state == RunState.COMPLETED and len(entered) == 4
    assert [e.sequence for e in events] == list(range(1, 18))
    assert [e.state for e in events if e.stage is None] == ["queued", "running", "completed"]
    assert [e.stage for e in events[-7:]] == [
        Agent.CORRELATION, Agent.CORRELATION, Agent.RESPONSE, Agent.RESPONSE,
        Agent.REPORT, Agent.REPORT, None,
    ]
    assert all(e.run == result.run.ref for e in events)
    assert [e.at for e in events] == sorted(e.at for e in events)
    assert await history(h, 4) == events[4:]
    assert await history(h, len(events)) == []
    for cursor in (True, -1, 18):
        with pytest.raises(ValueError):
            await history(h, cursor)
    assert await h.cancel() is result
    retry = await service.submit(batch, batch.cases[0].ref).wait()
    assert retry.run.ref != result.run.ref
    assert retry.findings[0].evidence == result.findings[0].evidence


@scenario
async def test_subscriber_disconnect_and_waiter_cancellation_are_independent():
    gate = asyncio.Event()
    original = ThreatAgent.investigate

    async def paused(agent, ctx):
        await gate.wait()
        return await original(agent, ctx)

    with patch.object(ThreatAgent, "investigate", paused):
        h = start(Orchestrator())
        sub = h.events()
        assert (await anext(sub)).state == "queued"
        await sub.aclose()
        watcher = asyncio.create_task(h.wait())
        await asyncio.sleep(0)
        watcher.cancel()
        with pytest.raises(asyncio.CancelledError):
            await watcher
        gate.set()
        assert (await h.wait()).run.state == RunState.COMPLETED


@scenario
async def test_capacity_fifo_and_queued_cancellation():
    gate = asyncio.Event()
    original = RiskAgent.investigate
    started = []

    async def delayed(agent, ctx):
        started.append(ctx.run)
        await gate.wait()
        return await original(agent, ctx)

    with patch.object(RiskAgent, "investigate", delayed):
        service = Orchestrator(max_active=1, max_queued=2)
        first, skipped, last = [start(service, i) for i in range(3)]
        with pytest.raises(asyncio.QueueFull):
            start(service)
        assert (await skipped.cancel()).run.started_at is None
        assert [e.state for e in await history(skipped)] == ["queued", "cancelled"]
        assert last.run.state == RunState.QUEUED
        gate.set()
        for handle in (first, last):
            assert (await handle.wait()).run.state == RunState.COMPLETED
        assert started == [first.run.ref, last.run.ref]


@scenario
async def test_cancel_immediately_and_close():
    service = Orchestrator(max_active=1)
    one, two = start(service), start(service)
    assert (await one.cancel()).run.state == RunState.CANCELLED
    assert (await two.wait()).run.state == RunState.COMPLETED
    active, queued = start(service), start(service)
    await service.close()
    for h in (active, queued):
        assert (await h.wait()).run.state == RunState.CANCELLED
    with pytest.raises(RuntimeError):
        start(service)


@pytest.mark.parametrize("stage", [RiskAgent, CorrelationAgent, ResponseAgent, ReportAgent])
@scenario
async def test_cancel_awaits_children_and_preserves_finished_work(stage):
    stopped = asyncio.Event()
    entered = asyncio.Event()

    async def blocked(*args):
        entered.set()
        try:
            await asyncio.Event().wait()
        finally:
            await asyncio.sleep(0)
            stopped.set()

    with patch.object(stage, "investigate", blocked):
        h = start(Orchestrator())
        await entered.wait()
        async for event in h.events():
            if event.stage == Agent.LOG and event.state == "completed":
                break
        one, two = await asyncio.gather(h.cancel(), h.cancel())
    assert one is two and one.run.state == RunState.CANCELLED and stopped.is_set()
    assert one.results[0].agent == Agent.LOG
    assert bool(one.findings) == (stage in (ResponseAgent, ReportAgent))
    assert one.report is None
    if stage == ReportAgent:
        assert one.assessment is not None and one.recommendations
    else:
        assert one.assessment is None and not one.recommendations
    events = await history(h)
    assert events[-1].stage is None and events[-1].state == "cancelled"
    assert sum(e.stage is None and e.state == "cancelled" for e in events) == 1
    assert any(e.stage and e.state == "cancelled" for e in events)


@pytest.mark.parametrize("stage,expected", [
    (LogAgent, RunState.FAILED), (CorrelationAgent, RunState.FAILED),
    (ResponseAgent, RunState.FAILED),
    (EndpointAgent, RunState.PARTIAL), (RiskAgent, RunState.PARTIAL),
    (ThreatAgent, RunState.PARTIAL),
])
@scenario
async def test_failure_is_sanitized_and_optional_evidence_survives(stage, expected):
    with patch.object(stage, "investigate", side_effect=RuntimeError("private message")):
        h = start(Orchestrator())
        result = await h.wait()
    assert result.run.state == expected
    failed, = [r for r in result.results if r.outcome == Outcome.FAILED]
    assert failed.error_code == ErrorCode.INTERNAL
    assert "private" not in repr(result) + repr(await history(h))
    if stage == LogAgent:
        assert Agent.CORRELATION not in [e.stage for e in await history(h)]
    if expected == RunState.PARTIAL:
        assert result.findings[0].contribution == "urgent" and result.gaps
    elif stage == ResponseAgent:
        assert result.findings and result.response is None
    else:
        assert result.findings == ()


@pytest.mark.parametrize("stage,whole,expected", [
    (ThreatAgent, False, RunState.PARTIAL), (LogAgent, False, RunState.FAILED),
    (CorrelationAgent, False, RunState.FAILED), (ThreatAgent, True, RunState.FAILED),
    (CorrelationAgent, True, RunState.FAILED),
    (ResponseAgent, False, RunState.FAILED), (ResponseAgent, True, RunState.FAILED),
    (ReportAgent, False, RunState.FAILED), (ReportAgent, True, RunState.FAILED),
])
@scenario
async def test_deadlines(stage, whole, expected):
    async def never(*args):
        await asyncio.Event().wait()

    with patch.object(stage, "investigate", never):
        service = Orchestrator(stage_timeout=2 if whole else 0.15,
                               run_timeout=0.15 if whole else 2)
        h = start(service)
        result = await h.wait()
    assert result.run.state == expected
    assert any(r.error_code == ErrorCode.TIMEOUT for r in result.results)
    assert (await history(h))[-1].state == expected.value


@pytest.mark.parametrize("wrong", ["agent", "run", "empty", "type"])
@scenario
async def test_invalid_stage_never_completes(wrong):
    other = start(Orchestrator())
    await other.wait()

    async def invalid(agent, ctx):
        if wrong == "type":
            return {}
        return AgentResult(agent=Agent.THREAT if wrong == "agent" else Agent.LOG,
                           run=other.run.ref if wrong == "run" else ctx.run, outcome=Outcome.COMPLETED)

    with patch.object(LogAgent, "investigate", invalid):
        result = await start(Orchestrator()).wait()
    assert result.run.state == RunState.FAILED
    assert result.results[0].error_code == ErrorCode.INVALID_RESULT


@pytest.mark.parametrize("bad", [
    {"max_active": 0}, {"max_queued": -1}, {"max_active": True}, {"stage_timeout": 0},
    {"stage_timeout": float("nan")}, {"run_timeout": float("inf")},
])
def test_invalid_bounds(bad):
    with pytest.raises(ValueError):
        Orchestrator(**bad)


@scenario
async def test_wrong_run_correlation_is_discarded():
    first = await start(Orchestrator()).wait()
    from backend.agents.correlation import Correlation
    data = Correlation(result=first.correlation.result, findings=first.findings, gaps=())
    with patch.object(CorrelationAgent, "investigate", return_value=data):
        result = await start(Orchestrator()).wait()
    assert result.run.state == RunState.FAILED and not result.findings
    assert result.results[-1].error_code == ErrorCode.INVALID_RESULT


@scenario
async def test_optional_failure_does_not_leak_between_parallel_cases():
    batch = load_demo()
    original = ThreatAgent.investigate

    async def sometimes(agent, ctx):
        if ctx.case == batch.cases[0]:
            raise RuntimeError("private")
        return await original(agent, ctx)

    service = Orchestrator(max_active=4)
    with patch.object(ThreatAgent, "investigate", sometimes):
        handles = [service.submit(batch, case.ref) for case in batch.cases]
        results = await asyncio.gather(*(h.wait() for h in handles))
    assert [r.run.state for r in results] == [RunState.PARTIAL] + [RunState.COMPLETED] * 3
    for h, result in zip(handles, results, strict=True):
        assert all(r.snapshot == h.run.ref.snapshot for f in result.findings for r in f.evidence)
        assert all(e.run == h.run.ref for e in await history(h))


@scenario
async def test_explicit_cancel_while_all_specialists_are_running():
    entered = set()
    left = set()
    ready = asyncio.Event()

    async def wait(agent, ctx):
        entered.add(agent.agent)
        if len(entered) == 4:
            ready.set()
        try:
            await asyncio.Event().wait()
        finally:
            left.add(agent.agent)

    with patch.object(Specialist, "investigate", wait):
        h = start(Orchestrator())
        await ready.wait()
        result = await h.cancel()
        assert left == entered
    assert result.run.state == RunState.CANCELLED and result.results == ()
    assert sum(e.state == "cancelled" for e in await history(h)) == 5


@scenario
async def test_specialist_swallowing_cancel_cannot_publish_late_success():
    ready = asyncio.Event()
    original = RiskAgent.investigate

    async def suppress(agent, ctx):
        result = await original(agent, ctx)
        ready.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            return result

    with patch.object(RiskAgent, "investigate", suppress):
        h = start(Orchestrator())
        await ready.wait()
        result = await h.cancel()
    assert result.run.state == RunState.CANCELLED
    assert all(r.agent != Agent.RISK for r in result.results)


@scenario
async def test_no_network_or_machine_commands():
    with (patch("socket.socket.connect") as connect, patch("socket.getaddrinfo") as dns,
          patch("subprocess.Popen") as process, patch("os.system") as command):
        for i in range(4):
            assert (await start(Orchestrator(), i).wait()).run.state == RunState.COMPLETED
        for external in (connect, dns, process, command):
            external.assert_not_called()


@scenario
async def test_late_provider_result_cannot_change_cancelled_run():
    from threading import Event
    from backend.ingestion import ingest
    started, release, ended = Event(), Event(), Event()

    def provider():
        started.set()
        try:
            release.wait(2)
            raise OSError("late")
        finally:
            ended.set()

    batch = ingest(b"timestamp,event_type,source_ip\n2026-08-06T00:00:00Z,ok,192.0.2.8", format="csv")
    h = Orchestrator().submit(batch, batch.cases[0].ref, provider=provider, provider_version="v1")
    try:
        assert await asyncio.to_thread(started.wait, 1)
        result = await h.cancel()
        events = await history(h)
    finally:
        release.set()
    assert await asyncio.to_thread(ended.wait, 1)
    assert result.run.state == RunState.CANCELLED
    assert await h.wait() is result and await history(h) == events


@scenario
async def test_stale_report_is_rejected():
    previous = await start(Orchestrator()).wait()
    with patch.object(ReportAgent, "investigate", return_value=previous.report):
        run = await start(Orchestrator()).wait()
    assert run.run.state == RunState.FAILED
    assert run.report is None and run.findings
    assert run.results[-1].error_code == ErrorCode.INVALID_RESULT
