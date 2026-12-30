# Verification

## Test coverage

GitHub Actions runs the clean installation and dashboard checks on Linux, Windows and Intel macOS with Python 3.12 and 3.14. Local checks on Apple Silicon use Python 3.12.5 and 3.14.6. The [CI runs](https://github.com/WHYBLANCKK/Veyltrace/actions/workflows/verify.yml) show the latest results for each runner and revision.

| Check | Scope |
| --- | --- |
| Clean installation | Isolated environment, dependency consistency, launcher and module help, and the installed package tested outside the source tree |
| Python suite | 390 tests covering parsing, model invariants, agent behavior, case boundaries, review history, HTTP requests, storage and recovery |
| Offline workload | One time-linked pair in 10,000 invented records and three negative controls |
| Dashboard | JavaScript against an in-process API and temporary SQLite database, including all four samples, invalid files, import, review, revision selection, downloads and case re-import |
| Recovery | Both reconnect timings recovered 17 events in order with one run, one report revision and six evidence references |

The responsive layout was checked at desktop and narrow browser widths. Physical phone viewing has not been verified. A phone can read a privately transferred report if its viewer supports local HTML. The investigation service runs on the host computer.

See the [development guide](Development.md) for reproducible commands.

## What the disconnect test exercises

The test holds one specialist at a controlled point and then lets the original implementation run. Uvicorn serves the real streaming route over connected OS sockets, without binding a public or loopback listener. The client reads a live stage event and closes the socket. The test waits for the server to release the connection and subscriber, checks that the run is still active and retries the original request with the same key. A fresh connection resumes either before analysis finishes or after the job completes with no subscriber. The test compares the recovered journal and exported revision with the original run. Browser automatic reconnection is covered separately by simulated transport tests. No physical Wi-Fi outage was induced.

## Public log evaluation

The two 2,000-line samples come from Loghub's [OpenSSH](https://github.com/logpai/loghub/blob/master/OpenSSH/OpenSSH_2k.log) and [Linux](https://github.com/logpai/loghub/blob/master/Linux/Linux_2k.log) collections. See Zhu et al., *Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics*, ISSRE 2023. No raw logs or derived rows are tracked in this project.

| Sample | Rows | Mapped failures | Mapped successes | Other rows | Disjoint groups of three | Cited events |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| OpenSSH | 2,000 | 518 | 1 | 1,481 | 133 | 399 |
| Linux | 2,000 | 489 | 0 | 1,511 | 78 | 234 |

- Each sample represents one server. The mapper retains relative seconds, event category and per-sample identity relationships. It replaces usernames, addresses and server names, discards message text and leaves missing entities absent. It uses a placeholder date because syslog omits year and time zone.
- OpenSSH maps explicit password failures and accepted sign-ins. Duplicate PAM notifications, summarized repetitions and other lines remain context. Linux maps SSH PAM authentication failures. The mapper never resolves hostnames. Missing accounts and non-IP addresses cannot support a complete group.
- A separate batch calculation checked which failures shared an account, source and server within five minutes. The application produced one aggregate repeated-denials finding per sample, citing exactly the independently expected records. Both reports marked coverage partial because uploads lacked a local indicator list. Neither produced an unsupported multi-stage chain.
- A second pass added twelve explicitly fictional events to each background. All four injected chains matched the expected source IDs in each case. Only the repeated-denials check had positive evidence in the unmodified public samples. These tests do not establish compromise, precision, recall or performance on other log formats.
