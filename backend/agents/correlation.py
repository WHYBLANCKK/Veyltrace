"""Evidence-only, single-case correlation. No provider calls or incident scoring."""
import asyncio
from collections import defaultdict, deque
from datetime import timedelta
from itertools import groupby, zip_longest
from operator import attrgetter

from backend.domain.analysis import Agent, AgentResult, Finding, Observation, Outcome, Urgency
from backend.domain.base import DomainModel, Text
from backend.domain.evidence import SecurityEvent
from backend.domain.signals import (
    AccountActivity, AccountFactor, AddressCheck, CoverageGap,
    DeviceActivity, NetworkActivity, Timeline,
)

from .base import CaseContext, InvalidResult, counts, device_of, identified

RULE_VERSION = "chains-2"
SPECIALISTS = (Agent.LOG, Agent.THREAT, Agent.ENDPOINT, Agent.RISK)
SHORT = timedelta(minutes=5)
CHAIN = timedelta(minutes=10)


class Correlation(DomainModel):
    result: AgentResult
    findings: tuple[Finding, ...]
    gaps: tuple[Text, ...]


_SIGNALS = {
    Agent.THREAT: (AddressCheck, CoverageGap),
    Agent.ENDPOINT: (DeviceActivity, NetworkActivity, CoverageGap),
    Agent.RISK: (AccountActivity, AccountFactor, CoverageGap),
}


def validate_stage(ctx: CaseContext, agent: Agent, result: AgentResult,
                   version: str | None = None) -> None:
    if not isinstance(result, AgentResult) or result.agent != agent or result.run != ctx.run:
        raise InvalidResult("Mismatched stage or run")
    if result.outcome != Outcome.COMPLETED:
        return
    timeline = ctx.case.timeline
    if agent == Agent.LOG:
        if len(result.observations) != 1:
            raise InvalidResult("Expected one timeline")
        obs = result.observations[0]
        if (ctx.resolve(obs) != timeline or obs.signal != Timeline(
                start=timeline[0].timestamp, end=timeline[-1].timestamp,
                total=len(timeline), counts=counts(timeline))):
            raise InvalidResult("Timeline differs from the case")
    elif agent in SPECIALISTS:
        for obs in result.observations:
            signal = obs.signal
            if not isinstance(signal, _SIGNALS[agent]):
                raise InvalidResult("Wrong specialist signal")
            if isinstance(signal, AddressCheck):
                if version is not None and signal.version != version:
                    raise InvalidResult("Wrong provider version")
                for event in ctx.resolve(obs):
                    ip = event.source_ip if signal.role == "source" else event.destination_ip
                    if ip != signal.address or signal.source != ctx.source:
                        raise InvalidResult("Inconsistent indicator evidence")
        if {r for o in result.observations for r in o.evidence} != {e.ref for e in timeline}:
            raise InvalidResult("Specialist coverage differs from the case")


def validate_correlation(ctx: CaseContext, data: Correlation) -> None:
    if not isinstance(data, Correlation) or data.result.outcome != Outcome.COMPLETED:
        raise InvalidResult("Invalid correlation")
    validate_stage(ctx, Agent.CORRELATION, data.result)
    if len({f.finding_id for f in data.findings}) != len(data.findings):
        raise InvalidResult("Duplicate finding ID")
    supported = set()
    for obs in data.result.observations:
        ctx.resolve(obs)
        supported.add(obs.evidence)
    # Check structured support before any contribution can influence urgency.
    # Replaying the indexed rules also catches dropped chains and substituted IDs.
    expected = _chains(ctx.case.timeline)
    for i, (item, match) in enumerate(zip_longest(data.findings, expected), 1):
        if item is None or match is None:
            raise InvalidResult("Unexpected number of chains")
        rule, events = match
        if (item.run != ctx.run or item.evidence not in supported or item.rule_id != rule
                or item.finding_id != f"F{i:05d}" or item.contribution != _RULES[rule][-1]
                or item.evidence != tuple(e.ref for e in events)):
            raise InvalidResult("Unscoped or unsupported finding")


def _distinct_devices(first, second):
    a, b = device_of(first), device_of(second)
    if not a or not b or a.key != b.key or a.value.casefold() == b.value.casefold():
        return False
    return not (first.hostname and second.hostname
                and first.hostname.casefold() == second.hostname.casefold())


def _account(event):
    user = event.user_id
    return user if identified(user) else None


def _chains(events: tuple[SecurityEvent, ...]):
    """Keep the latest compatible precursor for each identity. Never join on prose."""
    scans, alerts, changes = {}, {}, {}
    failures = defaultdict(lambda: deque(maxlen=3))
    signed_in, accessed = {}, {}
    for stamp, group in groupby(events, key=attrgetter("timestamp")):
        rows = tuple(group)
        # Read prior timestamps first. A display tie cannot establish a sequence.
        identities = [(e, (device_of(e), e.source_ip, _account(e))) for e in rows]
        for e, key in identities:
            host, ip, user = key
            if not host:
                continue
            if e.event_type == "login_failure" and ip:
                scan = scans.get((host, ip))
                if scan and stamp - scan.timestamp <= SHORT:
                    yield "scan_denial", (scan, e)
            elif e.event_type == "process_spawn":
                alert = alerts.get(host)
                if alert and stamp - alert.timestamp <= SHORT:
                    yield "alert_process", (alert, e)
            elif e.event_type in {"lateral_movement", "remote_login"} and ip and user:
                change = changes.get((user, ip))
                if change and _distinct_devices(change, e) and stamp - change.timestamp <= SHORT:
                    yield "privilege_remote", (change, e)
            elif e.event_type == "data_exfiltration" and ip and user and e.destination_ip:
                prior = accessed.get(key)
                if prior and stamp - prior[0].timestamp <= CHAIN:
                    yield "denials_access_transfer", (*prior, e)

        # Work backwards through the chain so simultaneous stages cannot link.
        for e, key in identities:
            if e.event_type == "file_access" and key in signed_in:
                accessed[key] = (*signed_in[key], e)
        resets = set()
        for e, key in identities:
            host, ip, user = key
            if not host:
                continue
            if e.event_type == "port_scan" and ip:
                scans[host, ip] = e
            elif e.event_type == "malware_detection":
                alerts[host] = e
            elif e.event_type == "privilege_escalation" and user and ip:
                changes[user, ip] = e
            elif e.event_type == "login_success" and user and ip and key not in resets:
                resets.add(key)
                signed_in.pop(key, None)
                accessed.pop(key, None)
                denied = failures.pop(key, ())
                if len(denied) == 3 and stamp - denied[0].timestamp <= SHORT:
                    signed_in[key] = (*denied, e)
        for e, key in identities:
            if e.event_type == "login_failure" and all(key) and key not in resets:
                failures[key].append(e)


# These are contributions to a later policy decision, never a final verdict.
_RULES = {
    "scan_denial": (
        "A scan preceded a rejected login on the same device from the same source.",
        "The two records warrant checking whether the activity was expected.",
        "The rejection provides no evidence of successful access.", Urgency.REVIEW),
    "alert_process": (
        "A malware alert preceded process creation on the same device.",
        "Review the process and file evidence together.",
        "Neither file identity nor execution of the detected file is established.", Urgency.REVIEW),
    "privilege_remote": (
        "A permission alert preceded remote activity on a different device for the same account and source.",
        "Check whether the activity was authorized.",
        "The records do not establish the operator or use of the new permissions.", Urgency.REVIEW),
    "denials_access_transfer": (
        "Three denials preceded a successful login, file access and a transfer alert with a destination.",
        "The same account, device and source link the sequence and warrant immediate review.",
        "The transfer contents, completion and identity of the operator remain unverified.", Urgency.URGENT),
}

_PAIRS = {
    "login_failure": "port_scan", "process_spawn": "malware_detection",
    "lateral_movement": "privilege_escalation", "remote_login": "privilege_escalation",
    "data_exfiltration": "login_failure",
}


_REMOTE_GAP = (
    "No preceding permission alert met the five-minute, same-account, same-source "
    "and distinct-device requirements."
)
_UNLINKED = {
    "login_failure": "No preceding scan on the same device and source within five minutes.",
    "process_spawn": "No preceding malware alert on the same device within five minutes.",
    "lateral_movement": _REMOTE_GAP,
    "remote_login": _REMOTE_GAP,
    "data_exfiltration": (
        "Transfer lacks a destination or a complete, ordered sign-in and file access chain "
        "within the time and identity limits."
    ),
}


def _correlate(ctx: CaseContext, results: tuple[AgentResult, ...]) -> Correlation:
    if len(results) != len(SPECIALISTS) or {r.agent for r in results} != set(SPECIALISTS):
        raise InvalidResult("Expected one result per specialist")
    gaps, matches = set(), set()
    for stage in results:
        validate_stage(ctx, stage.agent, stage)
        if stage.outcome != Outcome.COMPLETED:
            if stage.agent == Agent.LOG:
                raise InvalidResult("Timeline required")
            gaps.add(f"{stage.agent.value} {stage.outcome.value} ({stage.error_code.value})")
        for obs in stage.observations:
            signal = obs.signal
            if isinstance(signal, CoverageGap):
                gaps.add(f"{stage.agent.value} missing {signal.field}")
            if isinstance(signal, AddressCheck) and signal.indicator:
                matches.update(obs.evidence)

    events = ctx.case.timeline
    findings, observations, linked = [], [], set()
    for rule, chain in _chains(events):
        refs = tuple(e.ref for e in chain)
        linked.add(refs[-1])
        fact, interpretation, limit, contribution = _RULES[rule]
        if matches.intersection(refs):
            fact += " A local indicator also matched a cited address."
        findings.append(Finding(
            run=ctx.run, rule_id=rule, finding_id=f"F{len(findings)+1:05d}", evidence=refs,
            observation=fact, interpretation=interpretation, limitation=limit,
            contribution=contribution,
        ))
        observations.append(Observation(description=fact, evidence=refs))

    types = {e.event_type for e in events}
    # A candidate can fail because of timing, incomplete data or conflicting
    # identities. Identify the exact unmet rule without claiming a causal link.
    unmatched = defaultdict(list)
    for e in events:
        kind = e.event_type
        if e.ref not in linked and (kind == "data_exfiltration" or _PAIRS.get(kind) in types):
            unmatched[kind].append(e.ref)
    for kind, refs in unmatched.items():
        note = _UNLINKED[kind]
        observations.append(Observation(description=note, evidence=tuple(refs)))
        gaps.add(note)
    result = AgentResult(run=ctx.run, agent=Agent.CORRELATION, outcome=Outcome.COMPLETED,
                         observations=tuple(observations))
    return Correlation(result=result, findings=tuple(findings), gaps=tuple(sorted(gaps)))


class CorrelationAgent:
    async def investigate(self, ctx: CaseContext, results: tuple[AgentResult, ...]) -> Correlation:
        return await asyncio.to_thread(_correlate, ctx, results)
