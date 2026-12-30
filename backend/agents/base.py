"""Shared read-only context, citation checks and error handling for specialists."""
import asyncio
from abc import ABC, abstractmethod
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import InitVar, dataclass, field
from types import MappingProxyType
from typing import ClassVar, TypeGuard

from pydantic import ValidationError

from backend.domain.analysis import Agent, AgentResult, ErrorCode, Finding, Observation, Outcome
from backend.domain.evidence import CaseSnapshot, EvidenceRef, SecurityEvent, Source, ValidatedImport
from backend.domain.runs import RunRef
from backend.domain.signals import CoverageGap, Device, EventCount, Signal


@dataclass(frozen=True, slots=True)
class CaseContext:
    """Select one case and its provenance from the validated import, once per run."""

    batch: InitVar[ValidatedImport]
    run: RunRef
    case: CaseSnapshot = field(init=False)
    source: Source = field(init=False)
    _index: Mapping[EvidenceRef, SecurityEvent] = field(init=False, repr=False, compare=False)

    def __post_init__(self, batch: ValidatedImport) -> None:
        case = next((c for c in batch.cases if c.ref == self.run.snapshot), None)
        if case is None or batch.record.import_id != self.run.snapshot.import_id:
            raise ValueError("Run does not belong to the supplied import and snapshot")
        object.__setattr__(self, "case", case)
        object.__setattr__(self, "source", batch.record.source)
        index = {e.ref: e for e in case.events}
        object.__setattr__(self, "_index", MappingProxyType(index))

    def resolve(self, observation: Observation | Finding) -> tuple[SecurityEvent, ...]:
        """Dereference original records in citation order, without copying log contents."""
        try:
            return tuple(self._index[ref] for ref in observation.evidence)
        except KeyError:
            raise InvalidResult("Evidence outside the active case") from None


def counts(events: Sequence[SecurityEvent]) -> tuple[EventCount, ...]:
    totals = Counter(event.event_type for event in events)
    return tuple(EventCount(event_type=k, count=v) for k, v in sorted(totals.items()))


def identified(value: str | None) -> TypeGuard[str]:
    return value is not None and value.casefold() not in {"unknown", "n/a", "-"}


def device_of(event: SecurityEvent) -> Device | None:
    if identified(event.machine_id):
        return Device(key="machine_id", value=event.machine_id)
    if identified(event.hostname):
        return Device(key="hostname", value=event.hostname)
    return None


def cited(signal: Signal, description: str, events: Iterable[SecurityEvent]) -> Observation:
    return Observation(signal=signal, description=description, evidence=tuple(e.ref for e in events))


def gap(field_name: str, description: str, events: Sequence[SecurityEvent]) -> Observation:
    return cited(CoverageGap(field=field_name), description, events)


class MissingInput(Exception):
    """No records contain inputs required for this stage."""


class ProviderUnavailable(Exception):
    """No suitable local data source is configured or readable."""


class InvalidResult(ValueError):
    """A provider or specialist returned inconsistent data."""


class Specialist(ABC):
    agent: ClassVar[Agent]
    required_inputs: ClassVar[tuple[str, ...]] = ()

    @abstractmethod
    def _observe(self, context: CaseContext) -> Iterable[Observation]:
        """Read only this case. Exceptions discard all provisional observations."""

    def _evaluate(self, context: CaseContext) -> AgentResult:
        def failure(outcome: Outcome, code: ErrorCode, *missing: str) -> AgentResult:
            return AgentResult(run=context.run, agent=self.agent, outcome=outcome,
                               error_code=code, missing_inputs=missing)

        try:
            result = AgentResult(
                run=context.run, agent=self.agent, outcome=Outcome.COMPLETED,
                observations=tuple(self._observe(context)),
            )
            if not result.observations or any(o.signal is None for o in result.observations):
                raise InvalidResult("Expected structured observations")
            cited_refs = {ref for obs in result.observations for ref in obs.evidence}
            if cited_refs != {event.ref for event in context.case.events}:
                raise InvalidResult("Expected a citation or coverage gap for every case event")
            return result
        except MissingInput:
            if not self.required_inputs:
                return failure(Outcome.FAILED, ErrorCode.INVALID_RESULT)
            return failure(Outcome.UNAVAILABLE, ErrorCode.MISSING_INPUT, *self.required_inputs)
        except ProviderUnavailable:
            return failure(Outcome.UNAVAILABLE, ErrorCode.PROVIDER_UNAVAILABLE, "local_indicators")
        except TimeoutError:
            return failure(Outcome.TIMED_OUT, ErrorCode.TIMEOUT)
        except (InvalidResult, ValidationError):
            return failure(Outcome.FAILED, ErrorCode.INVALID_RESULT)
        except Exception:
            # Exception text may contain file paths or input data.
            return failure(Outcome.FAILED, ErrorCode.INTERNAL)

    async def investigate(self, context: CaseContext) -> AgentResult:
        """Keep synchronous local providers and bounded analysis off the event loop."""
        return await asyncio.to_thread(self._evaluate, context)
