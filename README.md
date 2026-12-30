<p align="center">
  <img src="backend/frontend/mark.svg" width="64" height="64" alt="">
</p>
<h1 align="center">Veyltrace</h1>
<p align="center"><strong>Investigate security events locally, from the first log entry to a reviewed report.</strong></p>
<p align="center">
  <a href="https://github.com/WHYBLANCKK/Veyltrace/actions/workflows/verify.yml"><img src="https://github.com/WHYBLANCKK/Veyltrace/actions/workflows/verify.yml/badge.svg" alt="Verification status"></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/Python-3.12%2B-3848be" alt="Python 3.12 or newer"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-212742" alt="MIT license"></a>
</p>
<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#try-an-investigation">Try an investigation</a> ·
  <a href="docs/Log-Import.md">Log format</a> ·
  <a href="docs/Architecture.md">Architecture</a> ·
  <a href="docs/Verification.md">Verification</a>
</p>

Veyltrace is a single-user incident investigation tool for developers, students and analysts reviewing exported logs. Import JSON or CSV, inspect a UTC timeline and see which events support each finding. The dashboard explains missing evidence, suggests follow-up checks and keeps a revision history of your decisions.

The analysis uses deterministic rules and runs offline after installation. It requires no API key, cloud account or AI subscription. Veyltrace only analyzes the records you supply. It never changes firewall rules, disables accounts or runs a response command.

## Quick start

Install **Python 3.12 or newer** with pip and venv. [Download the source ZIP](https://github.com/WHYBLANCKK/Veyltrace/archive/refs/heads/main.zip) and extract it, or clone the repository.

```sh
git clone https://github.com/WHYBLANCKK/Veyltrace.git
cd Veyltrace
```

Open a terminal in the folder containing `pyproject.toml`. The first installation normally needs internet access to download Python dependencies.

**macOS and Linux**

```sh
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/python -m backend
```

**Windows PowerShell**

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
.\.venv\Scripts\python.exe -m backend
```

Open **[127.0.0.1:8000](http://127.0.0.1:8000)** on the same computer. Leave the terminal open. Press **Ctrl+C** to stop the server. Next time, run only the last command from the same folder.

To try the samples without keeping case history, append `--temporary` to the launch command. Add `--port 8001` if port 8000 is busy.

## Try an investigation

1. Under **Sample cases**, choose **Account activity & file transfer**. The walkthrough displays the completed investigation one stage at a time.
2. Select **Connections** to see how the account, device and source address tie six events together. Choose **Open report** and then **View evidence** to inspect the records.
3. Check the limitations before recording a decision. An outbound transfer alert alone cannot establish what left the device.
4. Select **Export report** and choose a revision. Download **Offline HTML** for reading, **JSON** for structured results or **Markdown** for a written record.

| Sample | What to investigate |
| --- | --- |
| Account activity & file transfer | Three failed sign-ins, a success, file access and a transfer alert |
| Database access attempt | A service scan and a rejected administrator login 34 seconds later |
| Endpoint malware alert | A process started on the device after an alert |
| Privilege change & remote access | An account appeared on a second device after a permission change |

### Import your own events

Start with [database.csv](docs/examples/database.csv) or [database.json](docs/examples/database.json). Use **Choose file → Import records → Start investigation**. When a file contains multiple cases, select one before starting.

```csv
case_id,event_id,timestamp,event_type,machine_id,source_ip,user_id
db-01,D1,2026-08-06T14:22:11Z,port_scan,SRV-DB-001,198.51.100.23,
db-01,D2,2026-08-06T14:22:45Z,login_failure,SRV-DB-001,198.51.100.23,admin
```

Here the device, address and timing support a **Review** finding. The rejected login provides no evidence of successful access. A useful next step is to check whether the scan was scheduled.

- Each file can contain up to **5 MiB and 10,000 rows**. Each event needs a timestamp with a time zone, an event type and an account, device, hostname or IP address.
- Map vendor-specific logs to the [supported schema and event names](docs/Log-Import.md). Unknown event names remain visible in the timeline.
- Dashboard uploads have no configured address reputation list. A **Partial** result preserves available findings and identifies the missing checks. An empty findings list cannot establish that a system is safe.
- **Download case JSON** saves the normalized events for a fresh investigation. A report download preserves the findings and reviews for one revision.

## How it works

```mermaid
flowchart TB
    A[CSV, JSON or sample] --> B[Validate and group by case]
    B --> C[Orchestrator]
    C --> D[Timeline]
    C --> E[IP indicators]
    C --> F[Devices]
    C --> G[Accounts]
    D & E & F & G --> H[Correlate events]
    H --> I[Assess urgency and recommend checks]
    I --> J[Report and human review]
```

Four specialists run in parallel. Three subsequent stages connect records, assess urgency and produce a report. SQLite stores case snapshots, runs, progress and review revisions. The browser receives progress through server-sent events and can reconnect to the same run.

[Architecture and API](docs/Architecture.md) · [Specialists](docs/Specialists.md) · [Correlation rules](docs/Orchestration.md) · [Risk and response](docs/Risk-and-Response.md)

## Privacy and storage

Use a private folder on a trusted computer. The dashboard listens on loopback. Keep it off public networks. The default database, `var/veyltrace.sqlite3`, and downloaded reports are **unencrypted**. **Settings & local data** shows the active storage location. Deleting an import removes its related cases and revisions, while downloaded copies remain on disk.

The desktop app runs on the host computer. For read-only viewing on a second device, transfer an offline HTML report privately to a viewer that supports local HTML files.

[Workspace guide](docs/Local-Workspace.md) · [Security policy](SECURITY.md)

## Development and verification

From the project root, use the Python executable from the environment above.

```sh
.venv/bin/python -m pip install '.[test]'
.venv/bin/python -m pytest -q
.venv/bin/python -m checks.offline
```

The tests cover input validation, case isolation, recovery after a dropped progress connection, review history and exports. The offline check uses 10,000 synthetic events. See the [verification notes](docs/Verification.md) for the separate public-log evaluation and its limitations.

[Development guide](docs/Development.md) · [Contributing](CONTRIBUTING.md) · [CI results](https://github.com/WHYBLANCKK/Veyltrace/actions)

## License

Distributed under the [MIT License](LICENSE).
