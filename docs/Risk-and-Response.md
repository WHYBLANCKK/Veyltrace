# Risk and response

Run the [Python investigation example](Orchestration.md) to see the priority, evidence, coverage gaps and suggested checks. The Response Agent runs after correlation. It has no command runner, network access requirement or authority to change accounts, devices or firewall rules.

## How the decision works

The coordinator records the correlation rule version and policy version on the run. Policy `triage-1` applies the first matching row below. It uses structured evidence. Log prose, severity labels and indicator descriptions cannot set the priority.

| Priority | Required support | What the user gets |
| --- | --- | --- |
| Urgent | A verified chain of three denied logins, success, file access and a transfer alert with a destination. All six records must meet the time and identity checks. | Prompt review of account activity, file records and the destination. |
| Review | Another verified chain, a group of repeated denials, a sign-in from an unlisted device or a local address match. | Specific human checks for each supported rule. |
| Insufficient evidence | No escalation condition and at least one coverage gap, unexplained event or unsupported category. | Missing context and an explanation. No unsupported recommendation. |
| Informational | Complete required coverage, no escalation and only health checks, successful logins, logouts or file access. | An explanation limited to the supplied records. No review request. |

The rules use local heuristics. No numeric score or probability is implied. A single producer alert cannot establish a chain. A successful run can still have insufficient evidence. Conversely, a partial run can be urgent when the records support it and an optional provider is unavailable.

The [four chains](Orchestration.md) use strict event ordering and inclusive time limits. Version `chains-2` discards placeholder device identifiers before matching, with a usable hostname as fallback. The [account specialist](Specialists.md) requires three denials within five minutes for the same account, device and source. Unlisted devices require an explicit inventory. Address matches require the appropriate versioned list.

## Reading the result

- `result.run.state` describes execution. `result.assessment.urgency` describes the incident. When response fails or is cancelled, the assessment is absent. Completed stage evidence remains available.
- `result.correlation.findings` holds the ordered chains. `result.findings` includes those chains and independent review signals. The policy avoids repeating signals already covered by a chain. A conflicting transfer source can invalidate the transfer chain while leaving three linked denials for review.
- `result.gaps` lists missing coverage. Inspect the original stage observations for the affected event IDs and the stage outcomes for unavailable providers.
- Each item in `result.recommendations` links to one or more finding IDs. Each finding cites original event IDs in the same run and case. Repeated matches for the same rule share one review request, with urgent advice first.
- Every recommendation requires human review. The backend neither records a decision automatically nor performs any response action. The [workspace](Local-Workspace.md) saves a new immutable revision for each review.

## Expected fictional cases

| Demo | Priority | Evidence | First check |
| --- | --- | --- | --- |
| Account and file activity | Urgent | E01–E06 | Confirm the sign-in and check transfer records. |
| Database activity | Review | E07–E08 | Check planned maintenance and later authentication records. |
| Endpoint activity | Review | E09–E10 | Compare process ancestry and file identifiers. |
| Privilege and remote access | Review | E11–E12 | Verify the permission change and both device identities. |

The database case retains a missing account on E07. The remote access case retains a missing destination address on E12. These limits remain visible alongside the supported findings.
