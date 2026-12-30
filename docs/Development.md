# Backend development

The Python package in `backend/` includes [file ingestion](Log-Import.md), [four investigation specialists](Specialists.md) and [orchestration and correlation](Orchestration.md). The root launcher and installed CLI serve the same application.

## Set up

Use Python 3.12 or newer. The backend suite has been tested with Python 3.12 and 3.14. From the repository root on macOS or Linux, run

```sh
python3 -m venv .venv
.venv/bin/python -m pip install '.[test]'
.venv/bin/python -m pip check
.venv/bin/python -m pytest -q
```

The CLI test starts the installed command from a temporary directory with Python path overrides removed. This catches import problems that the repository root can mask. Use a regular install so the launcher does not depend on editable install hooks. During development, run `.venv/bin/python -m backend` from the project root to load local changes. Repeat the installation command to update the installed CLI after changes.

Installation needs the dependencies in a package index or a local wheel cache. Tests are local and use invented records. They require no server, network access or credentials.

For the optional DOM tests, install Node 24 or newer and jsdom 29.1.1 in the checks directory, then run the following commands. Only the test harness uses jsdom.

```sh
npm install --prefix checks --no-save --no-package-lock jsdom@29.1.1
.venv/bin/python -m checks.ui_cases | node checks/ui.cjs
```

The replay harness uses recorded API responses with simulated delivery and disconnection. To connect the actual JavaScript to the real application on a temporary SQLite database, run the following with the same Node and jsdom setup.

```sh
.venv/bin/python -m checks.workspace
```

This test sends dashboard requests to the in-process ASGI service. It checks actual review revisions, imports, saved history and exports. The DOM and transport are simulated. HTTPX buffers progress events. Native layout, download dialogs, keyboard behavior and live reconnection need a separate browser pass.

## Offline check

Run `.venv/bin/python -m checks.offline` in a fresh process. A process-local audit hook blocks the tested Python socket and DNS operations. The check imports 10,000 synthetic events with an out-of-order pair and verifies the expected citations and both backend report formats. It tests three controls with a different device, an expired window and an unmapped event name. It exercises the in-memory pipeline without starting a server. It tests correctness on invented records. Detection accuracy on real logs remains unmeasured.

## What the models guarantee

- `backend/domain/evidence.py` scopes every event by import, internal case ID and snapshot version. The same external key can recur in a different import. The aggregate checks counts and prevents repeated IDs or source row numbers. The timeline is sorted by UTC time and event ID in both Python and serialized data.
- `backend/domain/runs.py` keeps investigation attempts separate. A queued run may start or be cancelled. A running investigation can complete, return partial results, fail or be cancelled. A terminal state cannot transition again. Create a new run ID for a retry.
- `backend/domain/analysis.py` distinguishes unavailable data, timeout and failure from a successful lookup with no observations. The orchestrator owns the run. The other seven components each return a result.
- `backend/domain/reports.py` checks the complete report against its case. Local findings may only cite events in that snapshot. Recommendations must cite known findings. Repeating a decision with the same note returns the saved revision. A conflicting decision raises `ReviewConflict`. Recording approval never executes an action.

## Contract boundaries

Construct domain values with typed fields and immutable tuples. Use `model_validate_json` for serialized domain objects. Use the [log importer](Log-Import.md) for the input rows in `docs/examples/`. The adapter adds server-owned IDs, row numbers and normalized fields before constructing a validated import.

Timestamps require aware Python datetime values or ISO strings with a T separator, seconds, up to six fractional digits and an explicit Z or numeric offset. Identifiers are nonblank printable strings of at most 128 characters. Human-readable text allows up to 4,096 printable characters. Reject invalid values without silently truncating. Log details are data, never instructions.

Test reports include hand-constructed observations and findings. Domain validation checks references and consistency. Specialists emit structured observations. The coordinator returns correlated findings and their limitations. The [response policy](Risk-and-Response.md) assigns incident priority and supplies review recommendations. The [local workspace](Local-Workspace.md) persists validated results and review revisions in SQLite.

## Clean installation and recovery

Use Python 3.12 or later. Each command below runs on the named operating system and refuses a mismatched host. It creates a temporary environment, installs the package with test dependencies, runs the installed CLI and module from outside the checkout, checks dependencies, runs pytest and performs the offline workload. Add `--dashboard` after installing Node and jsdom as described above.

| System | Command |
| --- | --- |
| Windows PowerShell | `py -3 checks/clean_install.py --expect Windows` |
| Linux | `python3 checks/clean_install.py --expect Linux` |
| macOS | `python3 checks/clean_install.py --expect Darwin` |

For offline installation set `PIP_NO_INDEX=1` and point `PIP_FIND_LINKS` at local wheels for the platform, including build and test dependencies. To repeat just the real HTTP streaming checks, use `python -m pytest -q tests/integration/test_live_recovery.py` in a test environment. The tests use connected OS sockets and no listening port.

## Public log check

Use the two public samples linked in the [audit](Verification.md#public-log-evaluation) outside the repository. With Node and the project's Python environment available, run from the project root.

```sh
node checks/loghub.cjs /path/to/OpenSSH_2k.log /path/to/Linux_2k.log | .venv/bin/python -m checks.loghub
```

The mapper replaces identifiers in memory and emits only numeric category codes, anonymous keys and time offsets. The Python check runs each sample alone, then with labeled fictional controls. Other raw log formats require separate mapping. Keep the datasets and any derived inputs outside version control.
