"""Typed specialist observations, kept separate from incident-level conclusions."""
from enum import StrEnum
from typing import Annotated, Literal, Self

from pydantic import AfterValidator, Field, model_validator

from .base import DomainModel, Identifier, Instant, Positive, unique
from .evidence import Address, Source


class EventCount(DomainModel):
    event_type: Identifier
    count: Positive


def _distinct_counts(items: tuple[EventCount, ...]) -> tuple[EventCount, ...]:
    unique((item.event_type for item in items), "event type")
    return items


Counts = Annotated[tuple[EventCount, ...], Field(min_length=1), AfterValidator(_distinct_counts)]


class Timeline(DomainModel):
    kind: Literal["timeline"] = "timeline"
    start: Instant
    end: Instant
    total: Positive
    counts: Counts

    @model_validator(mode="after")
    def check_bounds(self) -> Self:
        if self.start > self.end or sum(item.count for item in self.counts) != self.total:
            raise ValueError("Inconsistent timeline bounds or counts")
        return self


class AddressCheck(DomainModel):
    kind: Literal["address_check"] = "address_check"
    address: Address
    role: Literal["source", "destination"]
    dataset: Identifier
    version: Identifier
    source: Source
    # None means no match in this dataset. It says nothing about safety.
    indicator: Identifier | None = None


class Device(DomainModel):
    key: Literal["machine_id", "hostname"]
    value: Identifier


class DeviceActivity(DomainModel):
    kind: Literal["device_activity"] = "device_activity"
    device: Device
    hostnames: tuple[Identifier, ...]
    counts: Counts


class NetworkActivity(DomainModel):
    kind: Literal["network_activity"] = "network_activity"
    device: Device
    source_ip: Address | None
    destination_ip: Address


class AccountActivity(DomainModel):
    kind: Literal["account_activity"] = "account_activity"
    account: Identifier
    counts: Counts


class Factor(StrEnum):
    REPEATED_DENIALS = "repeated_denials"
    PERMISSION_CHANGE = "permission_change"
    REMOTE_ACCESS_ALERT = "remote_access_alert"
    TRANSFER_ALERT = "transfer_alert"
    MALWARE_ALERT = "malware_alert"
    UNLISTED_DEVICE = "unlisted_device"


class AccountFactor(DomainModel):
    kind: Literal["account_factor"] = "account_factor"
    account: Identifier
    factor: Factor
    baseline_version: Identifier | None = None

    @model_validator(mode="after")
    def check_baseline(self) -> Self:
        if (self.factor == Factor.UNLISTED_DEVICE) != (self.baseline_version is not None):
            raise ValueError("Only a device baseline comparison requires a baseline version")
        return self


class CoverageGap(DomainModel):
    """A record-level omission when other records in the case can still be analyzed."""

    kind: Literal["coverage_gap"] = "coverage_gap"
    field: Literal["address", "device", "account", "destination_ip", "login_context", "baseline"]


Signal = Annotated[
    Timeline | AddressCheck | DeviceActivity | NetworkActivity | AccountActivity
    | AccountFactor | CoverageGap,
    Field(discriminator="kind"),
]
