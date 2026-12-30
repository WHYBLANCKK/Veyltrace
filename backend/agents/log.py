"""Full case timeline with exact per-type counts."""
from collections.abc import Iterator

from backend.domain.analysis import Agent, Observation
from backend.domain.signals import Timeline

from .base import CaseContext, Specialist, cited, counts


class LogAgent(Specialist):
    agent = Agent.LOG

    def _observe(self, context: CaseContext) -> Iterator[Observation]:
        events = context.case.timeline
        timeline = Timeline(
            start=events[0].timestamp,
            end=events[-1].timestamp,
            total=len(events),
            counts=counts(events),
        )
        yield cited(timeline, f"Events in UTC order ({len(events)} total).", events)
