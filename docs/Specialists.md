# Investigate a case with four specialists

After [setting up the backend](Development.md), run this example from the repository root. It uses the bundled fictional endpoint case. Each specialist reads the same case independently and returns observations tied to original records. No API key, server or network access is needed.

```sh
.venv/bin/python - <<'PY'
import asyncio
from backend.agents import CaseContext, EndpointAgent, LogAgent, RiskAgent, ThreatAgent
from backend.domain.runs import RunRef
from backend.ingestion import load_demo

batch = load_demo("scenario_3")
ctx = CaseContext(batch, RunRef(run_id="example", snapshot=batch.cases[0].ref))

async def inspect_case():
    for agent in (LogAgent(), ThreatAgent(), EndpointAgent(), RiskAgent()):
        result = await agent.investigate(ctx)
        print(result.agent, result.outcome, result.error_code, result.missing_inputs)
        for observation in result.observations:
            ids = [r.event_id for r in observation.evidence]
            print(" ", ids, observation.description)

asyncio.run(inspect_case())
PY
```

Look for two events, E09 and E10. Both belong to one machine. Only E10 lists the destination 203.0.113.60. The fictional indicator matches that destination. The records alone cannot establish that the detected file ran.

## Reading results

Use the typed `observation.signal` for program logic. Use `ctx.resolve(observation)` to retrieve the cited records, including source rows and details. Treat all log fields and indicator labels as untrusted text.

| Specialist | What it checks | Limits |
| --- | --- | --- |
| Log | UTC timeline, start and end, per-type counts and all event IDs | Event IDs break ties for display. They do not establish causal order. |
| Threat | Exact canonical IP matches, grouped separately by source and destination, with list name, version and origin | A null indicator means no match in this list. Reputation remains unknown. |
| Endpoint | Device activity and hostnames, plus source and destination pairs from the same row | Machine ID takes precedence. A hostname alone forms a separate identity. No probing or inference from free text. |
| Risk | Account activity, repeated sign-in denials, producer alerts and optional device comparisons | No attribution of intent, numerical score, overall urgency or response action. |

A completed specialist can include cited `coverage_gap` observations for individual rows. A missing device or account across the entire case makes that specialist unavailable. An address check needs at least one source or destination and a usable list. Missing inputs and missing providers have separate error codes. Timeouts reported by providers and unexpected failures discard provisional output. The [coordinator](Orchestration.md) handles concurrent execution and deadlines.

## Using uploaded records

Select a case from a [validated import](Log-Import.md) in place of the demo batch. Uploads never use the demo list. To check addresses, supply a trusted local callable that returns a validated list. Optional account context applies only to its stated import. The following invented inputs illustrate both interfaces with an uploaded batch.

```python
from backend.agents import AccountBaseline, Indicator, IndicatorSet, KnownDevices
from backend.domain.evidence import Source

local_list = IndicatorSet(
    name="example-list", version="1", source=Source.UPLOAD,
    entries=(Indicator(address="192.0.2.10", label="review"),),
)
threat = ThreatAgent(lambda: local_list)
risk = RiskAgent(AccountBaseline(
    import_id=batch.record.import_id, version="inventory-1",
    accounts=(KnownDevices(account="analyst", machine_ids=("laptop-1",)),),
))
```

The provider is called once per eligible case. Without a list, the Threat Agent returns `unavailable`. Without an account baseline, the Risk Agent still describes account events and skips device comparisons. Demos ignore uploaded context.

## Account rules

- Count only structured `login_failure` records for the same account, device and source IP. Three within five minutes, including the boundary, form one cited group. Each failure contributes to at most one group. A `login_success` clears that group’s pending failures before the next distinct timestamp. The threshold is a local heuristic.
- Preserve producer labels for `malware_detection`, `data_exfiltration`, `privilege_escalation` and `lateral_movement` as account associations. Severity and free text cannot trigger a factor. Other event types remain in the counts.
- For both account and device identifiers, treat missing values and the placeholders `unknown`, `n/a` and `-` as unattributed. Compare other account and device IDs exactly. Compare successful sign-ins with an optional known-device list by machine ID only. An unlisted machine warrants review. A missing ID or missing baseline account prevents comparison.
