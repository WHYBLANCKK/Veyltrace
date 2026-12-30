"""Build one validated immutable revision from the actual stage outputs."""
import asyncio
from datetime import UTC, datetime

from backend.domain.analysis import Agent, AgentResult, Outcome
from backend.domain.reports import ReportRevision
from backend.domain.runs import InvestigationRun, RunState

from .base import CaseContext, InvalidResult
from .correlation import Correlation
from .response import ResponsePlan


def _assemble(ctx, run, stages, correlation, response, earliest):
    partial = any(stage.outcome != Outcome.COMPLETED for stage in stages)
    state = RunState.PARTIAL if partial else RunState.COMPLETED
    report = AgentResult(run=ctx.run, agent=Agent.REPORT, outcome=Outcome.COMPLETED)
    return ReportRevision(
        run=run.transition(state, max(earliest, datetime.now(UTC))),
        snapshot=ctx.case, source=ctx.source, results=(*stages, report),
        findings=correlation.findings + response.supplemental,
        assessment=response.assessment, recommendations=response.recommendations,
    )


class ReportAgent:
    async def investigate(self, ctx: CaseContext, run: InvestigationRun,
                          stages: tuple[AgentResult, ...], correlation: Correlation,
                          response: ResponsePlan, earliest: datetime) -> ReportRevision:
        return await asyncio.to_thread(_assemble, ctx, run, stages, correlation, response, earliest)


def validate_report(ctx, run, stages, correlation, response, report):
    """Verify the assembled revision against the original validated stage inputs."""
    if (not isinstance(report, ReportRevision) or report.revision != 1
            or report.source != ctx.source or report.snapshot != ctx.case
            or report.run != run.transition(report.run.state, report.run.finished_at)
            or report.results[:-1] != stages
            or report.results[-1] != AgentResult(run=ctx.run, agent=Agent.REPORT, outcome=Outcome.COMPLETED)
            or report.assessment != response.assessment
            or report.recommendations != response.recommendations
            or report.findings != correlation.findings + response.supplemental):
        raise InvalidResult("Report differs from the investigation")
