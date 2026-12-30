# Importing incident logs

The Python backend can import one UTF-8 JSON array or one CSV file with a header. A successful import returns a validated collection of cases in memory. No database writes, network requests or automatic response actions occur. The [dashboard](Local-Workspace.md) stores validated cases only after import confirmation.

## Try the examples

After [setting up the backend](Development.md), run the following from the repository root. The [JSON](examples/database.json) and [CSV](examples/database.csv) examples describe the same two events.

```sh
.venv/bin/python - <<'PY'
from pathlib import Path
from backend.ingestion import ingest, load_demo

for fmt in ("json", "csv"):
    with Path(f"docs/examples/database.{fmt}").open("rb") as stream:
        batch = ingest(stream, format=fmt)
    for case in batch.cases:
        print(fmt, case.external_case_key, [event.ref.event_id for event in case.timeline])

for case in load_demo().cases:
    print(case.external_case_key, len(case.timeline))
PY
```

Each example yields case key `db-01` and events `D1` and `D2`, 34 seconds apart. Internal IDs differ on every import. For one built-in case, use `load_demo("scenario_2")`.

## Input contract

Pass bytes or a readable binary stream to `ingest` with an explicit format of `"csv"` or `"json"`. Callers open and close streams. The importer does not accept server paths. It buffers up to 5 MiB in memory and reads at most one extra byte to detect overflow. One import may contain 1 to 10,000 data records across all cases. The size limit includes a leading UTF-8 byte order mark, if present.

JSON must contain a single array of flat objects with string values. Omit optional values or use null. CSV uses comma separators, double quotes and the same field names. An empty CSV cell represents a missing value. Double embedded quotes and quote cells that contain commas. Blank records, repeated header names, unknown columns and duplicate JSON keys are errors. Provide exactly one header. Names are case sensitive. Physical CSV lines are capped at 16,384 characters including line endings. All supported fields fit even with escaped quotes. Nested JSON values are rejected before decoding their contents.

| Field | Requirement | Meaning |
|---|---|---|
| timestamp | Required | ISO date and time with seconds, optional 1–6 fractional digits and Z or a numeric offset such as +05:30 |
| event_type | Required | Event category. Unrecognized names are preserved for context. |
| user_id | Entity | Account mentioned in the event |
| machine_id | Entity | Device identifier |
| hostname | Entity | Device name |
| source_ip | Entity | IPv4 or IPv6 origin without zone suffix |
| destination_ip | Entity | IPv4 or IPv6 destination without zone suffix |
| case_id | Optional, all or none | External grouping key scoped to this import |
| event_id | Optional | Identifier unique throughout this import, including across cases |
| severity | Optional | Severity supplied by the source, separate from the investigation's own assessment |
| details | Optional | Plain text for review, up to 4,096 characters |

Each event needs at least one of the five entity fields. Except for timestamps, IP addresses and details, fields are printable identifiers up to 128 characters. Text must be nonempty, with no control characters or surrounding whitespace. For unknown JSON values use null or omit the field. A literal string such as “unknown” is still a value in an uploaded file.

## Event names that trigger findings

The importer accepts other event names for the timeline. Only the exact names below participate in these four sequences. Map your source fields and event names before importing. For example, a source using `failed_sign_in` needs to use `login_failure` for the scan rule. Use the mapping only when the events mean the same thing.

| Sequence, in time order | Matching conditions |
| --- | --- |
| `port_scan` → `login_failure` | Same device and source IP within five minutes. |
| `malware_detection` → `process_spawn` | Same device within five minutes. |
| `privilege_escalation` → `remote_login` or `lateral_movement` | Same account and source IP, distinct devices within five minutes. |
| Three `login_failure` events → `login_success` → `file_access` → `data_exfiltration` | Same device, account and source IP. The success must follow the three failures within five minutes. The transfer alert requires a destination IP and must occur within ten minutes of the first failure. |

Use consistent device identifiers. The rules prefer `machine_id` and fall back to `hostname`. An alert describes what the source reported. An empty findings list does not establish that the activity was safe.

## Case isolation

- With no case IDs, all records belong to one new case. With case IDs, every record must have one. Matching keys from different files never combine.
- Missing event IDs become `row-00001`, `row-00002` and so on. Collisions with explicit IDs reject the import. If reordering a file must preserve event IDs, supply them explicitly.
- The timeline uses UTC time, then event ID. The source row number is one-based and excludes the CSV header. Repeated activities with distinct IDs stay separate.
- The caller receives an entire validated import or an error. A failure on the last row cannot publish the preceding rows.

## Invalid data

Catch `backend.ingestion.IngestionError`. Its `code` is a stable category. Its `row` and `field` are populated when the location is known. A missing entity uses the group name `entity`. File and header errors may have no data row. Unknown column names and record contents are withheld from public messages.

| Error | How to correct it |
|---|---|
| file_too_large, too_many_records | Reduce the file to both limits. Keep related records together. |
| invalid_utf8, invalid_json, invalid_csv | Export UTF-8 and check quoting, separators and array structure. |
| missing_column, duplicate_column, unknown_column, column_count | Match the table above and check each record's width. |
| mixed_grouping, duplicate_event_id | Make case keys consistent and give events unique IDs. |
| missing_entity, invalid_value, text_required | Check the indicated field, timestamp offset and entity values. |

## Demonstrations

Only the bundled fixture can receive Demo status. The original four exercises contain 6, 2, 2 and 2 events. The adapter preserves event types, times, device associations and original row numbers, including when selecting one case. The fixture uses reserved documentation addresses and gives the two named remote destinations explicit fields. These are fictional scenario facts. Uploaded text is never mined for addresses or treated as independent confirmation.

The legacy “unknown” placeholder on the database scan becomes an absent account in the bundled demo. The adapter uses a fixed membership list for the original twelve observations. Missing, repeated or unexpected fixture records fail validation. Uploading a file with the same content always follows the ordinary upload rules.
