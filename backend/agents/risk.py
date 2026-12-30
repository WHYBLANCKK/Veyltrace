"""Account-level evidence. Overall incident urgency belongs to the response stage."""
from collections import defaultdict, deque
from collections.abc import Iterator
from datetime import timedelta
from typing import Self

from pydantic import Field, model_validator

from backend.domain.analysis import Agent, Observation
from backend.domain.base import DomainModel, Identifier, unique
from backend.domain.evidence import SecurityEvent, Source
from backend.domain.signals import AccountActivity, AccountFactor, Device, Factor

from .base import CaseContext, InvalidResult, MissingInput, Specialist, cited, counts, device_of, gap, identified


class KnownDevices(DomainModel):
    account: Identifier
    machine_ids: tuple[Identifier, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def check_ids(self) -> Self:
        unique(self.machine_ids, "known machine")
        return self


class AccountBaseline(DomainModel):
    """Optional caller-provided context scoped to exactly one uploaded import."""

    import_id: Identifier
    version: Identifier
    accounts: tuple[KnownDevices, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def check_accounts(self) -> Self:
        unique((row.account for row in self.accounts), "account")
        return self


_ALERTS = {
    "malware_detection": Factor.MALWARE_ALERT,
    "data_exfiltration": Factor.TRANSFER_ALERT,
    "privilege_escalation": Factor.PERMISSION_CHANGE,
    "lateral_movement": Factor.REMOTE_ACCESS_ALERT,
}
_WINDOW = timedelta(minutes=5)
_THRESHOLD = 3


class RiskAgent(Specialist):
    agent = Agent.RISK
    required_inputs = ("user_id",)

    def __init__(self, baseline: AccountBaseline | None = None):
        self._baseline = baseline

    def _observe(self, context: CaseContext) -> Iterator[Observation]:
        baseline = self._baseline if context.source == Source.UPLOAD else None
        if baseline and baseline.import_id != context.case.ref.import_id:
            raise InvalidResult("Account context belongs to another import")
        accounts: dict[str, list[SecurityEvent]] = defaultdict(list)
        unattributed = []
        for event in context.case.timeline:
            if not identified(event.user_id):
                unattributed.append(event)
            else:
                accounts[event.user_id].append(event)
        if not accounts:
            raise MissingInput

        known = {row.account: set(row.machine_ids) for row in baseline.accounts} if baseline else {}
        for account, events in accounts.items():
            yield cited(
                AccountActivity(account=account, counts=counts(events)),
                f"Account {account} (event count {len(events)}).", events,
            )
            yield from self._factors(account, events)
            if baseline:
                logins = [e for e in events if e.event_type == "login_success"]
                skipped = [e for e in logins if not identified(e.machine_id) or account not in known]
                if skipped:
                    yield gap("baseline", "Missing machine ID or account in supplied baseline.",
                              skipped)
                different = [
                    e for e in logins if identified(e.machine_id) and account in known
                    and e.machine_id not in known[account]
                ]
                if different:
                    yield cited(
                        AccountFactor(account=account, factor=Factor.UNLISTED_DEVICE,
                                      baseline_version=baseline.version),
                        f"{account} signed in on a machine absent from the supplied list.",
                        different,
                    )
        if unattributed:
            yield gap("account", "No attributable account on these records.", unattributed)

    @staticmethod
    def _factors(account: str, events: list[SecurityEvent]) -> Iterator[Observation]:
        # Retain only the most recent failures. Emit disjoint groups, never
        # listing the same failed sign-in as multiple independent bursts.
        windows: dict[tuple[Device, str], deque[SecurityEvent]] = defaultdict(deque)
        alerts: dict[str, list[SecurityEvent]] = defaultdict(list)
        incomplete = []
        # IDs break timeline ties for display only. A success clears prior
        # failures before the next distinct timestamp, independent of its ID.
        resets: set[tuple[Device, str]] = set()
        timestamp = None
        for event in events:
            if event.timestamp != timestamp:
                for key in resets:
                    windows.pop(key, None)
                resets.clear()
                timestamp = event.timestamp
            if event.event_type in _ALERTS:
                alerts[event.event_type].append(event)
            if event.event_type not in {"login_failure", "login_success"}:
                continue
            device = device_of(event)
            if not device or not event.source_ip:
                incomplete.append(event)
                continue
            key = (device, event.source_ip)
            if event.event_type == "login_success":
                resets.add(key)
                continue
            window = windows[key]
            while window and event.timestamp - window[0].timestamp > _WINDOW:
                window.popleft()
            window.append(event)
            if len(window) == _THRESHOLD:
                yield cited(
                    AccountFactor(account=account, factor=Factor.REPEATED_DENIALS),
                    f"{account} had three denied sign-ins from one address on one device "
                    "within five minutes.",
                    window,
                )
                window.clear()

        for kind, matching in alerts.items():
            yield cited(
                AccountFactor(account=account, factor=_ALERTS[kind]),
                f"Source records associate {account} with {kind}. Attribution is unconfirmed.",
                matching,
            )
        if incomplete:
            yield gap("login_context", "Missing device or source prevents a sign-in comparison.",
                      incomplete)
