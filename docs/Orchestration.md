# Run a local investigation

The Python workflow connects [validated imports](Log-Import.md) to the [four specialists](Specialists.md) and the correlation and [risk and response](Risk-and-Response.md) stages. After [installing the backend](Development.md), run this from the repository root.

```sh
.venv/bin/python - <<'PY'
import asyncio
from backend.core import Orchestrator
from backend.ingestion import load_demo

async def main():
    batch = load_demo("scenario_1")
    service = Orchestrator()
    try:
        handle = service.submit(batch, batch.cases[0].ref)
        async for event in handle.events():
            print(event.sequence, event.stage or "run", event.state)
        result = await handle.wait()
        for finding in result.findings:
            print(finding.rule_id, [r.event_id for r in finding.evidence])
            print(finding.observation, finding.limitation)
        if result.assessment:
            print(result.assessment.urgency, result.assessment.explanation)
        for advice in result.recommendations:
            print(advice.finding_ids, advice.advice)
        print("Coverage gaps", result.gaps)
    finally:
        await service.close()

asyncio.run(main())
PY
```

The first demo links E01 through E06. The three recorded denials precede a successful login, file access and a transfer alert. The records do not establish which files left the device or who operated it.

## Using the coordinator

- Create one coordinator per worker on one event loop. Defaults allow two active runs and eight waiting in arrival order. Excess submissions raise `asyncio.QueueFull`. Each submission creates a new run ID. Keep the handle to follow an existing investigation.
- Pass a validated batch and one of its snapshot references. For uploads, pass `provider=lambda: local_list, provider_version=local_list.version` and an optional `baseline` as shown in the [specialist examples](Specialists.md). The list must be local, trusted and versioned. Demos ignore upload providers. Missing indicators yield partial coverage.
- Use `handle.events(after=last_sequence)` to replay later progress and follow new events. Sequences start at one per run. A stage of `None` marks a run transition. Each run ends with one terminal run event. Closing a subscription or cancelling a waiter leaves the investigation running.
- Use `await handle.cancel()` to stop the run and retain finished results. Use `await service.close()` to stop accepting work and cancel pending jobs. A synchronous provider already running in a thread may finish after cancellation. Its late output is discarded. Providers must bound their own work and avoid side effects.
- The stage timeout defaults to 10 seconds. The 30-second execution deadline starts when the run begins, excluding queue time. A Log, Correlation, Response or Report failure or an expired execution deadline fails the run. Optional stage failures yield `partial` when correlation succeeds. Record-level omissions appear as coverage gaps even when stages complete.
- Read `result.results` for the stage outcomes and `result.findings` for the evidence. A completed run with no matching rules makes no assertion that a case is safe. The Python coordinator runs in memory. The [workspace service](Local-Workspace.md) journals its progress and report revisions in SQLite.

## Correlation rules in chains-2

The coordinator verifies the timeline against the snapshot. The correlation agent checks specialist evidence, retains coverage gaps and annotates a chain when a cited address matched a local list. It searches original structured events for the following ordered sequences. A missing optional agent cannot erase the underlying records.

| Rule | Required relationship | Evidence limit |
| --- | --- | --- |
| `denials_access_transfer` | Last three denials before a success within five minutes of the first denial, followed by file access and a transfer alert with a destination. All six records share account, device and source, spanning at most ten minutes. | Urgent contribution. No assertion of successful transfer, contents or operator identity. |
| `scan_denial` | A scan followed by a rejected login on the same device from the same source within five minutes. | Review contribution. No proof of access. |
| `alert_process` | A malware alert followed by process creation on the same device within five minutes. | Review contribution. The process may be unrelated to the alerted file. |
| `privilege_remote` | A privilege alert followed by a lateral movement or remote login record for the same account and source within five minutes on distinct devices. | Review contribution. The new permissions may never have been used. |

Windows include the upper boundary. Distinct stages require increasing UTC timestamps. The three denial records may share a timestamp. Each successful login resets the history for that identity, including denials tied with the success. Within a case, the rules retain the latest precursor per grouping key and can reuse a precursor for separate subsequent records. A device ID and a hostname alone do not prove two distinct machines. Shared hostnames also preclude the two-device rule.

Unlinked candidate records carry a cited explanation of the unmet condition. Unknown accounts and devices are excluded where the rule requires that identity. Case membership alone, severity labels, prose and indicator matches cannot create a chain. These are local heuristics tested on fictional cases. The response policy uses these contributions to determine urgency. No actions are executed.
