# Synthetic Windows event ingestion

## Data flow

The FastAPI handler calls `ingestion.ingest_sample()` with no arguments. It reads only [the project fixture](../data/samples/windows_auth_sample.jsonl). Pydantic validates each line before SQLite stores it. [TG-AUTH-001](detection-rules.md) runs in the same write transaction. A validation, storage or detection error rolls back the batch.

## JSONL schema

Each line is one UTF-8 JSON object. All five fields are required. Extra fields are rejected. The importer accepts up to 1,000 records of 4,096 bytes each including the line ending.

| Field | Type and meaning |
| --- | --- |
| event_id | Stable string such as `demo-001`. Use demo- and 3–10 digits. |
| timestamp | ISO date and time with T and an explicit offset or Z. Stored as UTC with microseconds. |
| windows_event_id | Integer 4624 for success or 4625 for failure. This value can repeat. |
| account | Fictional lab- prefix followed by 1–32 lowercase letters, digits or hyphens. |
| source_ip | IPv4 string in 192.0.2.0/24 or 198.51.100.0/24. |

The server adds `source_file` and one-based `source_line`. Keep the sample synthetic. Never paste real event data or credentials into it.

## Storage

The first storage request creates `data/traceguard.sqlite3`, outside the samples folder and covered by .gitignore. Each operation opens a connection with foreign keys enabled. The event ID is the primary key of `security_events`. Identical normalized records count as duplicates and keep their original provenance. A reused ID with changed fields rejects the batch. Alerts in `security_alerts` link to events through the composite key in `alert_event_evidence`. Time and account/source indexes support ordered review and detection.

## Try it

Start the server using the [README](../README.md). Run these commands in another Ubuntu terminal. Keep the server on 127.0.0.1 without a proxy or port forwarding.

```bash
base=http://127.0.0.1:8000/api/v1
curl -sS -X POST "$base/events/ingest-sample"
curl -sS "$base/events"
curl -sS "$base/alerts"
```

Copy an alert ID from the last response and replace ALERT_ID in `curl -sS "$base/alerts/ALERT_ID"`.

| Method and path | HTTP 200 response |
| --- | --- |
| GET / | Application name and version |
| GET /health | Status, service identifier and version |
| POST /api/v1/events/ingest-sample | Counts of processed, inserted and duplicate rows, plus new alerts |
| GET /api/v1/events | Events in UTC time order with provenance |
| GET /api/v1/alerts | Alerts with supporting event IDs, latest first |
| GET /api/v1/alerts/{alert_id} | One alert by 64-character lowercase hexadecimal ID |

On an empty database the sample returns `{"processed":9,"inserted":9,"duplicates":0,"alerts_created":1}`. Repeat the POST to see nine duplicates and no new alerts. Match the alert's event_ids against event_id in the events list.

Errors use JSON with a detail field. HTTP 422 covers invalid IDs, unexpected POST bodies or parameters, and invalid samples. Record errors include line and reason without echoing the record. A valid but unknown alert ID returns 404. Nonlocal requests and cross-origin browser writes return 403. Unavailable storage returns 503.

## Scope

This is a single-user lab with no authentication, pagination, deletion or live log collection. Do not expose it publicly. The database accumulates evidence and keeps previous alerts if the fixture changes. Tests use temporary files and never require a live server.
