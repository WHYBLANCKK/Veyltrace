"""Exact, offline indicator matching. The caller supplies any upload indicator set."""
from collections import defaultdict
from collections.abc import Callable, Iterator
from typing import Self

from pydantic import Field, model_validator

from backend.domain.analysis import Agent, Observation
from backend.domain.base import DomainModel, Identifier, unique
from backend.domain.evidence import Address, SecurityEvent, Source
from backend.domain.signals import AddressCheck

from .base import (
    CaseContext, InvalidResult, MissingInput, ProviderUnavailable, Specialist, cited, gap,
)


class Indicator(DomainModel):
    address: Address
    label: Identifier


class IndicatorSet(DomainModel):
    name: Identifier
    version: Identifier
    source: Source
    entries: tuple[Indicator, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def check_unique(self) -> Self:
        unique((i.address for i in self.entries), "indicator address")
        return self


# Fictional scenario context. These reserved addresses have no real-world verdict.
_DEMO = IndicatorSet(
    name="fictional-demo",
    version="1",
    source=Source.DEMO,
    entries=(
        Indicator(address="192.0.2.19", label="reported sign-in source"),
        Indicator(address="198.51.100.23", label="reported scanner"),
        Indicator(address="203.0.113.28", label="flagged transfer destination"),
        Indicator(address="203.0.113.60", label="flagged process destination"),
    ),
)


class ThreatAgent(Specialist):
    agent = Agent.THREAT
    required_inputs = ("source_ip", "destination_ip")

    def __init__(self, provider: Callable[[], IndicatorSet] | None = None):
        self._provider = provider

    def _dataset(self, source: Source) -> IndicatorSet:
        if source == Source.DEMO:
            return _DEMO
        if self._provider is None:
            raise ProviderUnavailable
        try:
            data = self._provider()
        except TimeoutError:
            raise
        except OSError:
            raise ProviderUnavailable from None
        if not isinstance(data, IndicatorSet) or data.source != Source.UPLOAD:
            raise InvalidResult("Invalid indicator provider or source")
        return IndicatorSet.model_validate(data)

    def _observe(self, context: CaseContext) -> Iterator[Observation]:
        groups: dict[tuple[str, str], list[SecurityEvent]] = defaultdict(list)
        unaddressed = []
        for event in context.case.timeline:
            if event.source_ip:
                groups["source", event.source_ip].append(event)
            if event.destination_ip:
                groups["destination", event.destination_ip].append(event)
            if not (event.source_ip or event.destination_ip):
                unaddressed.append(event)
        if not groups:
            raise MissingInput

        data = self._dataset(context.source)
        index = {entry.address: entry.label for entry in data.entries}
        for (role, address), events in groups.items():
            label = index.get(address)
            fact = AddressCheck(
                role=role, address=address, dataset=data.name, version=data.version,
                source=context.source, indicator=label,
            )
            verdict = f"matched {label}" if label else "no match, reputation unknown"
            yield cited(fact, f"{role.title()} {address} in {data.name} v{data.version} — {verdict}.",
                        events)
        if unaddressed:
            yield gap("address", "No structured address on these records.", unaddressed)
