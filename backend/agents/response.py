"""Deterministic triage and human review advice. This module has no action executor."""
import asyncio
from collections import defaultdict

from backend.domain.analysis import (
    Agent, AgentResult, Finding, Observation, Outcome, RiskAssessment, Urgency,
)
from backend.domain.base import DomainModel
from backend.domain.reports import Recommendation
from backend.domain.signals import AccountFactor, AddressCheck, CoverageGap, Factor

from .base import CaseContext, InvalidResult
from .correlation import SPECIALISTS, Correlation, validate_correlation, validate_stage

POLICY_VERSION = "triage-1"

# Order is the display priority. Repeated findings share one review request.
_ADVICE = {
    "denials_access_transfer": (
        "Promptly confirm the sign-in with the account owner. Compare the file audit trail "
        "and transfer records with the approved destination and business purpose."
    ),
    "scan_denial": (
        "Check the maintenance schedule and authorized scanner list. Review later authentication "
        "records for the same source and server."
    ),
    "alert_process": (
        "Compare the detection record with process ancestry, file identifiers and timestamps "
        "before attributing execution to the detected file."
    ),
    "privilege_remote": (
        "Compare the permission change with the approved request. Verify both device identities "
        "and review the remote session records for actual use of those permissions."
    ),
    "repeated_denials": (
        "Check whether the account owner expected these sign-in attempts and review the next "
        "authentication records for the same device and source."
    ),
    "unlisted_device": (
        "Check enrollment records and confirm the device with the account owner. "
        "Verify when the supplied inventory was updated."
    ),
    "indicator_match": (
        "Verify the local indicator list, its date and the address role. Compare the cited "
        "activity with expected use of that address."
    ),
}
_SIGNALS = {
    "repeated_denials": (
        "The account specialist identified repeated sign-in denials.",
        "The pattern warrants checking authentication history.",
        "Denials alone do not demonstrate account access.",
    ),
    "unlisted_device": (
        "A sign-in used a machine absent from the supplied account inventory.",
        "Confirm the device assignment.",
        "The inventory may be incomplete or outdated.",
    ),
    "indicator_match": (
        "A recorded address matched a supplied local indicator.",
        "Verify the context and address role.",
        "A list match alone cannot establish malicious activity.",
    ),
}
_ROUTINE = frozenset({"health_check", "login_success", "logout", "file_access"})
_REASONS = {
    "scan_denial": "A scan preceded a rejected login from the same source on the same device.",
    "alert_process": "A device recorded a malware alert followed by process creation.",
    "privilege_remote": "A permission alert and remote activity share an account and source.",
    **{rule: values[0] for rule, values in _SIGNALS.items()},
}
_EXPLANATIONS = {
    Urgency.URGENT: (
        "Three denials, a successful sign-in, file access and a transfer alert form a "
        "time-linked sequence on the same account, device and source. Confirm the transfer."
    ),
    Urgency.REVIEW: "Review the cited evidence. It does not establish a confirmed compromise.",
    Urgency.INSUFFICIENT: (
        "No supported escalation was established. Check the listed gaps and obtain the missing "
        "context before drawing a conclusion."
    ),
    Urgency.INFORMATIONAL: (
        "All supplied records have coverage and fit the routine event list. No review rule "
        "matched. This assessment is limited to these records."
    ),
}


class ResponsePlan(DomainModel):
    result: AgentResult
    assessment: RiskAssessment
    supplemental: tuple[Finding, ...]
    recommendations: tuple[Recommendation, ...]


def _signals(ctx, correlation, stages):
    """Surface independent review signals once, without inventing a chain."""
    covered = {ref for finding in correlation.findings for ref in finding.evidence}
    groups = defaultdict(set)
    for stage in stages:
        for obs in stage.observations:
            signal = obs.signal
            if isinstance(signal, AccountFactor) and signal.factor in (
                Factor.REPEATED_DENIALS, Factor.UNLISTED_DEVICE,
            ):
                # Keep the full denial group if even one of its records is separate.
                if not covered.issuperset(obs.evidence):
                    groups[signal.factor.value].update(obs.evidence)
            elif isinstance(signal, AddressCheck) and signal.indicator:
                groups["indicator_match"].update(r for r in obs.evidence if r not in covered)
    for rule, (fact, meaning, limit) in _SIGNALS.items():
        if not groups[rule]:
            continue
        yield Finding(
            run=ctx.run, finding_id=f"S-{rule}", rule_id=rule,
            evidence=tuple(e.ref for e in ctx.case.timeline if e.ref in groups[rule]),
            observation=fact, interpretation=meaning, limitation=limit, contribution=Urgency.REVIEW,
        )


def _assess(ctx, correlation, stages, findings):
    gaps = set(correlation.gaps)
    for stage in stages:
        if stage.outcome != Outcome.COMPLETED:
            gaps.add(f"{stage.agent.value} {stage.outcome.value} ({stage.error_code.value})")
        for obs in stage.observations:
            if isinstance(obs.signal, CoverageGap):
                gaps.add(f"{stage.agent.value} missing {obs.signal.field}")
    cited = {ref for finding in findings for ref in finding.evidence}
    for event in ctx.case.timeline:
        if event.ref not in cited and event.event_type not in _ROUTINE:
            gaps.add("Some event types lack a supported interpretation. Check related records.")

    if any(f.contribution == Urgency.URGENT for f in findings):
        urgency = Urgency.URGENT
    elif findings:
        urgency = Urgency.REVIEW
    elif gaps:
        urgency = Urgency.INSUFFICIENT
    else:
        urgency = Urgency.INFORMATIONAL
    explanation = _EXPLANATIONS[urgency]
    if urgency == Urgency.REVIEW:
        rules = {f.rule_id for f in findings}
        reasons = [reason for rule, reason in _REASONS.items() if rule in rules]
        explanation = " ".join([*reasons, explanation])
    if gaps and findings:
        explanation += " Coverage is incomplete. The cited evidence still supports this priority."
    return RiskAssessment(run=ctx.run, urgency=urgency, explanation=explanation,
                          gaps=tuple(sorted(gaps)))


def _plan(ctx: CaseContext, correlation: Correlation,
          stages: tuple[AgentResult, ...]) -> ResponsePlan:
    if len(stages) != len(SPECIALISTS) or {s.agent for s in stages} != set(SPECIALISTS):
        raise InvalidResult("Expected four specialist results")
    for stage in stages:
        validate_stage(ctx, stage.agent, stage)
        if stage.agent == Agent.LOG and stage.outcome != Outcome.COMPLETED:
            raise InvalidResult("Missing timeline")
    validate_correlation(ctx, correlation)
    return _decision(ctx, correlation, stages)


def _decision(ctx, correlation, stages) -> ResponsePlan:
    supplemental = tuple(_signals(ctx, correlation, stages))
    findings = correlation.findings + supplemental
    assessment = _assess(ctx, correlation, stages, findings)
    groups = defaultdict(list)
    for finding in findings:
        groups[finding.rule_id].append(finding.finding_id)
    recommendations = tuple(
        Recommendation(run=ctx.run, recommendation_id=f"R-{rule}",
                       finding_ids=tuple(groups[rule]), advice=advice, requires_review=True)
        for rule, advice in _ADVICE.items() if rule in groups
    )
    # Preserve evidence for the decision even when there is no escalation.
    refs = {ref for f in findings for ref in f.evidence}
    evidence = tuple(e.ref for e in ctx.case.timeline if not refs or e.ref in refs)
    observation = Observation(description=assessment.explanation, evidence=evidence)
    return ResponsePlan(
        result=AgentResult(run=ctx.run, agent=Agent.RESPONSE, outcome=Outcome.COMPLETED,
                           observations=(observation,)),
        assessment=assessment, supplemental=supplemental, recommendations=recommendations,
    )


def validate_response(ctx: CaseContext, correlation: Correlation,
                      stages: tuple[AgentResult, ...], data: ResponsePlan) -> None:
    """Only publish the exact decision and approved advice for the validated inputs."""
    if not isinstance(data, ResponsePlan) or data != _decision(ctx, correlation, stages):
        raise InvalidResult("Response does not match the evidence and policy")


class ResponseAgent:
    async def investigate(self, ctx: CaseContext, correlation: Correlation,
                          stages: tuple[AgentResult, ...]) -> ResponsePlan:
        return await asyncio.to_thread(_plan, ctx, correlation, stages)
