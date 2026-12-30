"""One event-loop coordinator. Progress and results live only as long as their handle."""
import asyncio
import math
from collections import deque
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import uuid4

from pydantic import ValidationError

from backend.agents import (
    AccountBaseline, CaseContext, EndpointAgent, IndicatorSet, LogAgent, ReportAgent, RiskAgent, ThreatAgent,
)
from backend.agents.base import InvalidResult
from backend.agents.correlation import (
    RULE_VERSION, SPECIALISTS, Correlation, CorrelationAgent, validate_correlation, validate_stage,
)
from backend.agents.report import validate_report
from backend.agents.response import POLICY_VERSION, ResponseAgent, ResponsePlan, validate_response
from backend.domain.analysis import Agent, AgentResult, ErrorCode, Finding, Outcome, RiskAssessment
from backend.domain.evidence import SnapshotRef, Source, ValidatedImport
from backend.domain.reports import Recommendation, ReportRevision
from backend.domain.runs import InvestigationRun, RunRef, RunState


@dataclass(frozen=True, slots=True)
class Progress:
    sequence: int
    run: RunRef
    at: datetime
    stage: Agent | None
    state: str


@dataclass(frozen=True, slots=True)
class Investigation:
    run: InvestigationRun
    results: tuple[AgentResult, ...]
    correlation: Correlation | None
    response: ResponsePlan | None
    report: ReportRevision | None

    @property
    def findings(self) -> tuple[Finding, ...]:
        chains = self.correlation.findings if self.correlation else ()
        return chains + self.response.supplemental if self.response else chains

    @property
    def assessment(self) -> RiskAssessment | None:
        return self.response.assessment if self.response else None

    @property
    def recommendations(self) -> tuple[Recommendation, ...]:
        return self.response.recommendations if self.response else ()

    @property
    def gaps(self) -> tuple[str, ...]:
        if self.assessment:
            return self.assessment.gaps
        return self.correlation.gaps if self.correlation else ()


class RunHandle:
    """Separate work ownership from any number of short-lived subscribers."""

    def __init__(self, run: InvestigationRun, cancel):
        self._run = run
        self._cancel = cancel
        self._cancel_requested = False
        self._done = asyncio.get_running_loop().create_future()
        self._events: list[Progress] = []
        self._changed = asyncio.Event()
        self._stages: dict[Agent, AgentResult] = {}
        self._correlation: Correlation | None = None
        self._response: ResponsePlan | None = None
        self._report: ReportRevision | None = None
        self._emit(None, run.state, run.queued_at)

    @property
    def run(self) -> InvestigationRun:
        return self._run

    def stage_result(self, agent: Agent) -> AgentResult | None:
        return self._stages.get(agent)

    def _now(self):
        return max(datetime.now(UTC), self._events[-1].at)

    def _emit(self, stage, state, at=None):
        self._events.append(Progress(len(self._events) + 1, self.run.ref, at or self._now(),
                                     stage, str(state)))
        self._changed.set()
        self._changed = asyncio.Event()

    def _transition(self, state):
        if self._report is not None:
            self._run = self._report.run
            now = self.run.finished_at
        else:
            now = self._now()
            self._run = self.run.transition(state, now)
        self._emit(None, state, now)
        if state != RunState.RUNNING:
            order = tuple(Agent)
            results = tuple(self._stages[a] for a in order if a in self._stages)
            self._done.set_result(Investigation(self.run, results, self._correlation, self._response, self._report))
            self._cancel = None

    async def wait(self) -> Investigation:
        return await asyncio.shield(self._done)

    async def cancel(self) -> Investigation:
        if self._cancel is not None:
            self._cancel_requested = True
            cancel, self._cancel = self._cancel, None
            cancel(self)
        return await self.wait()

    async def events(self, after: int = 0) -> AsyncIterator[Progress]:
        """Replay from a sequence cursor, then follow live until one terminal run event."""
        if type(after) is not int or not 0 <= after <= len(self._events):
            raise ValueError("Invalid progress cursor")
        while True:
            while after < len(self._events):
                after += 1
                yield self._events[after - 1]
            if self._done.done():
                return
            await self._changed.wait()


@dataclass(frozen=True, slots=True)
class _Job:
    handle: RunHandle
    context: CaseContext
    threat: ThreatAgent
    risk: RiskAgent


class Orchestrator:
    def __init__(self, *, max_active=2, max_queued=8, stage_timeout=10.0, run_timeout=30.0):
        if any(type(n) is not int or n < minimum
               for n, minimum in ((max_active, 1), (max_queued, 0))):
            raise ValueError("Invalid concurrency limits")
        if any(type(n) not in (int, float) or not math.isfinite(n) or n <= 0
               for n in (stage_timeout, run_timeout)):
            raise ValueError("Timeouts must be positive finite seconds")
        self._limit = max_active
        self._capacity = max_queued
        self._stage_timeout = stage_timeout
        self._run_timeout = run_timeout
        self._active: dict[RunHandle, asyncio.Task] = {}
        self._queue: deque[_Job] = deque()
        self._closed = False
        self._loop = None

    def submit(self, batch: ValidatedImport, snapshot: SnapshotRef, *,
               provider: Callable[[], IndicatorSet] | None = None,
               provider_version: str | None = None,
               baseline: AccountBaseline | None = None) -> RunHandle:
        loop = asyncio.get_running_loop()
        if self._closed or self._loop not in (None, loop):
            raise RuntimeError("Coordinator closed or belongs to another event loop")
        if len(self._active) >= self._limit and len(self._queue) >= self._capacity:
            raise asyncio.QueueFull
        self._loop = loop
        ref = RunRef(run_id=uuid4().hex, snapshot=snapshot)
        ctx = CaseContext(batch, ref)
        if ctx.source == Source.DEMO:
            version = "fictional-demo-1"
            baseline = provider = None
        elif provider is None:
            if provider_version is not None:
                raise ValueError("No provider supplied")
            version = "unavailable"
        else:
            if not provider_version or not callable(provider):
                raise ValueError("Supply a local provider and its version")
            version = provider_version
        run = InvestigationRun(ref=ref, rule_version=RULE_VERSION, provider_version=version,
                               policy_version=POLICY_VERSION, queued_at=datetime.now(UTC))
        handle = RunHandle(run, self._cancel)
        self._queue.append(_Job(handle, ctx, ThreatAgent(provider), RiskAgent(baseline)))
        self._dispatch()
        return handle

    def _dispatch(self):
        while self._queue and len(self._active) < self._limit and not self._closed:
            job = self._queue.popleft()
            self._active[job.handle] = asyncio.create_task(self._drive(job))

    def _cancel(self, handle):
        if handle in self._active:
            if handle.run.state == RunState.RUNNING:
                self._active[handle].cancel()
                return
            # A task cancelled before its first step cannot run its finally block.
            self._active.pop(handle).cancel()
        else:
            self._queue.remove(next(job for job in self._queue if job.handle is handle))
        handle._transition(RunState.CANCELLED)
        self._dispatch()

    async def close(self):
        self._closed = True
        handles = [job.handle for job in self._queue] + list(self._active)
        tasks = list(self._active.values())
        await asyncio.gather(*(h.cancel() for h in handles))
        await asyncio.gather(*tasks, return_exceptions=True)

    async def _drive(self, job):
        handle = job.handle
        handle._transition(RunState.RUNNING)
        state = RunState.FAILED
        try:
            async with asyncio.timeout(self._run_timeout):
                async with asyncio.TaskGroup() as group:
                    for agent in (LogAgent(), job.threat, EndpointAgent(), job.risk):
                        group.create_task(self._stage(job, agent.agent, agent))
                if handle._stages[Agent.LOG].outcome == Outcome.COMPLETED:
                    await self._stage(job, Agent.CORRELATION, CorrelationAgent())
                    if handle._correlation is not None:
                        await self._stage(job, Agent.RESPONSE, ResponseAgent())
                    if handle._response is not None:
                        await self._stage(job, Agent.REPORT, ReportAgent())
                    if handle._report is not None:
                        state = handle._report.run.state
        except asyncio.CancelledError:
            state = RunState.CANCELLED
        except Exception:
            # Includes overall timeout. Keep completed stages, never exception text.
            state = RunState.FAILED
        finally:
            handle._transition(state)
            self._active.pop(handle)
            self._dispatch()

    async def _stage(self, job, stage, worker):
        handle, ctx = job.handle, job.context
        handle._emit(stage, RunState.RUNNING)

        def failed(code):
            outcome = Outcome.TIMED_OUT if code == ErrorCode.TIMEOUT else Outcome.FAILED
            return AgentResult(run=ctx.run, agent=stage, outcome=outcome, error_code=code)

        try:
            deadline = asyncio.get_running_loop().time() + self._stage_timeout
            async with asyncio.timeout_at(deadline):
                if stage == Agent.CORRELATION:
                    inputs = tuple(handle._stages[a] for a in SPECIALISTS)
                    data = await worker.investigate(ctx, inputs)
                    await asyncio.to_thread(validate_correlation, ctx, data)
                    result = data.result
                elif stage == Agent.RESPONSE:
                    inputs = tuple(handle._stages[a] for a in SPECIALISTS)
                    data = await worker.investigate(ctx, handle._correlation, inputs)
                    await asyncio.to_thread(validate_response, ctx, handle._correlation, inputs, data)
                    result = data.result
                elif stage == Agent.REPORT:
                    inputs = tuple(handle._stages[a] for a in Agent if a != Agent.REPORT)
                    data = await worker.investigate(ctx, handle.run, inputs, handle._correlation,
                                                    handle._response, handle._now())
                    await asyncio.to_thread(validate_report, ctx, handle.run, inputs,
                                            handle._correlation, handle._response, data)
                    result = data.results[-1]
                else:
                    result = await worker.investigate(ctx)
                    version = handle.run.provider_version if ctx.source == Source.UPLOAD else None
                    await asyncio.to_thread(validate_stage, ctx, stage, result, version)
                if asyncio.current_task().cancelling():
                    raise asyncio.CancelledError
                if asyncio.get_running_loop().time() >= deadline:
                    raise TimeoutError
                if stage == Agent.CORRELATION:
                    handle._correlation = data
                elif stage == Agent.RESPONSE:
                    handle._response = data
                elif stage == Agent.REPORT:
                    handle._report = data
        except asyncio.CancelledError:
            if asyncio.current_task().cancelling():
                if handle._cancel_requested:
                    handle._emit(stage, RunState.CANCELLED)
                else:
                    result = failed(ErrorCode.TIMEOUT)
                    handle._stages[stage] = result
                    handle._emit(stage, result.outcome)
                raise
            result = failed(ErrorCode.INTERNAL)
        except TimeoutError:
            result = failed(ErrorCode.TIMEOUT)
        except (InvalidResult, ValidationError):
            result = failed(ErrorCode.INVALID_RESULT)
        except Exception:
            result = failed(ErrorCode.INTERNAL)
        handle._stages[stage] = result
        handle._emit(stage, result.outcome, handle._report.run.finished_at if handle._report else None)
