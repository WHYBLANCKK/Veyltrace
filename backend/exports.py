"""Render one saved revision. No new scoring or provider calls during export."""
import re
from html import escape

from backend.domain.reports import ReportRevision


def _safe(value):
    # Escape Markdown controls and raw HTML, including in identifiers and notes.
    return re.sub(r'([\\`*_{}\[\]()#+.!|~$:-])', r'\\\1', escape(str(value), quote=False))


def _ids(refs):
    return ", ".join(_safe(ref.event_id) for ref in refs)


def markdown(report: ReportRevision) -> str:
    run = report.run
    lines = [
        f"# Veyltrace investigation · revision {report.revision}",
        "", f"Source **{_safe(report.source or 'unspecified')}**",
        "", f"Run {_safe(run.ref.run_id)} · {_safe(run.state)}",
        "", f"Import {_safe(run.ref.snapshot.import_id)} · case {_safe(run.ref.snapshot.case_id)}",
        "", f"Rules {_safe(run.rule_version)} · policy {_safe(run.policy_version)} · "
        f"provider {_safe(run.provider_version)}",
        "", f"Finished {_safe(run.finished_at.isoformat())}",
        "", f"## Priority · {_safe(report.assessment.urgency)}", "",
        _safe(report.assessment.explanation),
        "", "## Coverage gaps", "",
    ]
    lines.extend(f"- {_safe(g)}" for g in report.assessment.gaps)
    if not report.assessment.gaps:
        lines.append("No recorded gaps.")
    lines.extend(["", "## Stages", ""])
    for stage in report.results:
        detail = f" ({_safe(stage.error_code)})" if stage.error_code else ""
        lines.append(f"- **{_safe(stage.agent)}** · {_safe(stage.outcome)}{detail}")
        for obs in stage.observations:
            lines.append(f"  - {_safe(obs.description)} · {_ids(obs.evidence)}")
    lines.extend(["", "## Evidence in UTC", ""])
    for event in report.snapshot.timeline:
        lines.extend([f"### {_safe(event.ref.event_id)} · {_safe(event.event_type)}", "",
                      f"{_safe(event.timestamp.isoformat())} · source row {event.row_number}", ""])
        for field in ("user_id", "machine_id", "hostname", "source_ip", "destination_ip",
                      "source_severity", "details"):
            if value := getattr(event, field):
                lines.append(f"- {field.replace('_', ' ').capitalize()} — {_safe(value)}")
        lines.append("")
    lines.extend(["## Findings", ""])
    for f in report.findings:
        lines.extend([f"### {_safe(f.finding_id)} · {_safe(f.rule_id)}", "",
                      f"Evidence — {_ids(f.evidence)}", "", _safe(f.observation), "",
                      _safe(f.interpretation), "", f"Limit — {_safe(f.limitation)}", ""])
    if not report.findings:
        lines.append("No supported findings.")
    lines.extend(["", "## Recommendations and decisions", "",
                  "Reviews only record human decisions. No actions were executed.", ""])
    reviews = {r.recommendation_id: r for r in report.reviews}
    for rec in report.recommendations:
        item = reviews.get(rec.recommendation_id)
        decision = item.decision if item else ("pending" if rec.requires_review else "not required")
        lines.extend([f"### {_safe(rec.recommendation_id)} · {_safe(decision)}", "",
                      _safe(rec.advice), "", "Findings — " + ", ".join(map(_safe, rec.finding_ids)), ""])
        if item:
            lines.extend([f"Reviewed {_safe(item.reviewed_at.isoformat())}", "",
                          f"Note — {_safe(item.note or 'None')}", ""])
    if not report.recommendations:
        lines.append("No review required.")
    return "\n".join(lines).strip() + "\n"


def render(report, fmt):
    if fmt == "json":
        return report.model_dump_json(indent=2)
    if fmt == "markdown":
        return markdown(report)
    raise ValueError("Unsupported format")
