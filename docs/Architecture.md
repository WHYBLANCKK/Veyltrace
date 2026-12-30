# Architecture

Veyltrace runs one Uvicorn worker on loopback. Starlette serves both the API and the bundled HTML, CSS, JavaScript and SVG assets from the same origin. Node is needed only for optional dashboard tests. SQLite holds the case history for one local workspace.

## Data flow

1. The [importer](Log-Import.md) validates the entire file before saving anything. A preview returns counts. Confirmation creates one import with one or more independent case snapshots.
2. The [orchestrator](Orchestration.md) creates a run for one snapshot. It starts four [specialists](Specialists.md) concurrently. Each reads the same immutable events and returns observations with evidence references.
3. The correlation stage matches event order, time windows and identities. It never infers a match from free text. The [response policy](Risk-and-Response.md) assigns a priority and generates review recommendations.
4. The report stage checks the referenced events and stores revision 1. A completed human review adds a new immutable revision. A review does not execute commands.
5. The dashboard can download a stored revision as JSON or Markdown. It can also build a standalone HTML reading copy or export the case events as an importable JSON array.

## Runtime boundaries

| Module | Responsibility |
| --- | --- |
| `backend/domain` | Pydantic models, case membership, run transitions and evidence integrity |
| `backend/ingestion` | Bounded parsing, normalization and the trusted fictional scenarios |
| `backend/agents` | Timeline, addresses, devices, accounts, correlation, assessment and reporting |
| `backend/core` | Scheduling, deadlines, cancellation and progress |
| `backend/storage` | SQLite transactions, worker ownership, progress journal and report history |
| `backend/api` | Same-origin requests, input limits, streaming and downloads |
| `backend/frontend` | Local dashboard, walkthrough, evidence filters and review controls |

An import, a case and a run have different identities. Repeating a request with the same idempotency key returns the original run for that case. **Run again** starts a new run. Re-importing an exported case creates a new snapshot and preserves the original investigation separately.

## Recovery and missing evidence

The service owns the job independently of the browser connection. The progress journal stores an ordered sequence for each run. A subscriber can reconnect with its last event ID. A server restart marks interrupted work explicitly so a user can decide whether to retry.

When an optional check is unavailable, the report can still include supported findings. A missing address list cannot establish that an address is safe. The bundled samples have fictional context that is never applied to uploaded files.

## Local API and storage

All routes below use the `/api/v1` prefix. The [workspace guide](Local-Workspace.md#integration-notes) covers request headers, content types and export formats.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/settings`, `/demos` | Workspace settings and sample list |
| POST | `/imports` | Preview or save uploaded events or a sample |
| GET | `/cases`, `/cases/{id}` | Search history or fetch a case and its runs |
| POST | `/cases/{id}/runs` | Start a run with an idempotency key |
| GET | `/runs/{id}`, `/runs/{id}/events` | Read a snapshot or follow progress |
| POST | `/runs/{id}/cancel` | Request cancellation |
| PUT | `/runs/{id}/recommendations/{rec}/review` | Record a decision |
| GET | `/runs/{id}/reports/{revision}` | Download a saved JSON or Markdown revision |
| DELETE | `/imports/{id}` | Confirm removal of every case and revision in an import |

The default database is `var/veyltrace.sqlite3` relative to the launch directory. The workspace is single-user and unencrypted. See [security and privacy](../SECURITY.md) before working with sensitive inputs.
