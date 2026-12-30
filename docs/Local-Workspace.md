# Local investigation workspace

Use Python 3.12 or newer. From the project directory, create the environment once and install the application.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/python -m pip check
```

If an older install reports `No module named 'backend'`, run `.venv/bin/python -m pip install .` from the project directory to replace the editable installation. On macOS, Python can skip a hidden editable install file. Starting with the module command below also works directly from the source folder when the dependencies are installed.

Start the server from the same directory each time. Open [the dashboard](http://127.0.0.1:8000) and stop it with Ctrl+C. To select a different local port, add `--port 8002` to the command.

```sh
.venv/bin/python -m backend
```

To try the dashboard without adding test cases to your saved history, run the following in a separate terminal from the project directory. Open [the temporary workspace](http://127.0.0.1:8001). Stopping it normally removes the temporary database. Downloads remain on disk. Use the standard command above for work you want to keep.

```sh
.venv/bin/python -m backend --port 8001 --temporary
```

Dependencies need a package index or a local wheel cache at installation. The app then runs with bundled assets and no external services, model subscription or API keys. The root `app.py` and `.venv/bin/veyltrace` launch this same application.

## First investigation

1. Click **Account activity & file transfer** under **Sample cases** to run a fictional investigation. Look for three failed sign-ins, a successful sign-in, file access and a transfer alert. The shared identifiers and timing give you a reason to check whether the transfer was authorized. An alert alone cannot establish what left the device.
2. For a file instead, use **Choose file** or drop a file onto **Import event logs**. Try [database.json](examples/database.json) or [database.csv](examples/database.csv). Preview validates the file without saving records. Confirm the counts and select **Import records**. For multiple cases, pick a case from the saved list before choosing **Start investigation**. See the [input format](Log-Import.md).
3. Watch the seven stages under **Investigation progress**. A completed run collapses the stage list. Expand it to inspect the results. The coordinator is the eighth component. **Cancel run** stops active work. Reopening a case displays its latest run. **Run again** starts another run with a distinct ID. Use the run selector to inspect earlier results.
4. Choose **View evidence** beside a finding. The timeline shows its source IDs, UTC times, original row numbers and structured fields. Use **Search evidence** to narrow the visible rows by event ID, time, account, device, IP or text. **Show all events** resets both filters. Press `/` outside a text field to search saved cases. Open **Agent evidence** to inspect individual observations and unavailable inputs.
5. Read the [policy](Risk-and-Response.md) and coverage gaps before choosing **Approve** or **Reject**. A single-line note is optional. Decisions record human review only. No command, account or network action runs.
6. Select a revision under **Export report**. The review panel reflects that revision. Older revisions are read-only. Choose a download below. Exported files contain case data in plain text and may include review notes. Keep them private.

## Downloads and phone viewing

| Control | What you get |
| --- | --- |
| Offline HTML | A self-contained reading copy of the selected revision with priority, limitations, findings, reviews, all events and a stage summary. Open in a browser that supports local HTML files. No scripts, server or network connection are required. |
| JSON | The full structured report for that revision, including agent results and citations. |
| Markdown | A text report with stage observations, evidence and decisions. |
| Download case JSON | All normalized events in the selected case, even if a timeline filter is active. Before a run, this button appears below the timeline. After a run, find it under **Export report**. |

For a new investigation, select **New investigation → Choose file**, open the file named `veyltrace-case-….json`, preview it, then select **Import records → Start investigation**. The import creates a fresh case with new internal IDs and source row numbers. Reviews, prior runs and demo-only context stay with the original. Keep the full report for those decisions. The original upload is useful for large cases because converted JSON can exceed the 5 MiB input limit.

A phone's loopback address points to the phone itself. A narrow dashboard layout does not provide cross-device access. You can read an exported report on another device without exposing the live database.

## Reading the dashboard

- **Walkthrough** shows what the backend recorded after a sample finishes. The time beside the run status measures analysis. Each step stays on screen for about four seconds to give you time to read it. The first four specialists run in parallel. The walkthrough presents them individually, then shows connections, assessment and report.
- Choose **Pause**, **Previous**, **Next** or a stage name to read at your own pace. **Open report** skips ahead. **Replay stages** reuses the same result. Reduced-motion preferences start playback paused.
- **Report only** opens the result immediately. Change **Sample view** above the samples or in **Settings & local data**. The browser remembers the preference when local storage is available. Imported logs always open the result directly after analysis.
- **Case history** shows where the records came from, run status, priority and UTC import time. **Completed** means processing finished. **Urgent** or **Review** tells you how to prioritize the findings. Use the filter beside the heading to narrow the list by run status.
- **Local only** opens the same panel as **Settings & local data**. Check the storage location, retention, rules and review policy versions there. Storage mode is chosen when starting the server.

## What stays on disk

The SQLite file defaults to `var/veyltrace.sqlite3` under the launch directory. **Settings & local data** shows the resolved path. Use a private working directory on a trusted machine. The application does not encrypt its database or authenticate separate OS users. A local session header prevents accidental cross-origin mutations. It is not a substitute for multi-user authorization. The launcher binds to loopback and disables proxy headers and access logs. Do not expose this service to a network.

The importer discards raw bytes after parsing. Saved snapshots include original normalized detail strings. History remains until you select a case, open settings and confirm deletion of its entire import. That deletes every linked case, run, stage, citation, review and revision. Active work blocks deletion. This is logical database deletion. It does not erase existing downloads, backups or all physical traces on disk.

Startup takes a single-worker lock. Unfinished queued work is marked cancelled and running work failed with an interruption reason. Completed runs and decisions survive restart. A disconnected progress stream can resume by event sequence without restarting the investigation. Retry deliberately after interruption.

## Integration notes

The [local API contract](Architecture.md#local-api-and-storage) lists routes. Use same-origin requests. Fetch `GET /api/v1/settings` in the local session and supply the returned session value as `X-Veyltrace-Session` on mutations. Do not record it in logs. Use a new `Idempotency-Key` for each intentional start and reuse it only for retries of the same case.

- Import raw JSON with `application/json` or CSV with `text/csv`. Use `?preview=1` to validate only. For a fictional case, POST an empty body with `?demo=scenario_1`. The maximum input is 5 MiB and 10,000 records.
- History supports `q`, `status`, `limit` and `offset`. Use `Last-Event-ID` or the initial `after` cursor for progress. Invalid cursors require a new run snapshot. Events carry their own run ID and sequence.
- Submit review JSON with `decision` set to `approved` or `rejected` and an optional `note`. An identical retry returns the current revision. A conflicting change returns 409. Exports use `?format=json` or `?format=markdown`. Delete an import with a JSON `confirm` value equal to its import ID.

The dashboard has no uploaded threat list or account inventory selector. Uploaded records can therefore yield a partial result. This is expected. A missing list cannot establish a clean reputation. The Python [specialist interfaces](Specialists.md) accept explicit local context.
