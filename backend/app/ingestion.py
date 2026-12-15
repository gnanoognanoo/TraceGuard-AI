"""Read one bounded, project-owned sample. No caller-supplied paths."""

import json

from pydantic import ValidationError

from . import store
from .detection import detect
from .models import SAMPLE_NAME, Event, Summary

SAMPLE = store.DATA / "samples" / SAMPLE_NAME


class InvalidSample(ValueError):
    def __init__(self, line, reason):
        self.line = line
        super().__init__(reason)


def unique_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate key")
        obj[key] = value
    return obj


def parse_record(raw, line):
    try:
        record = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_keys)
    except (ValueError, RecursionError):
        raise InvalidSample(line, "malformed JSON") from None
    try:
        return Event.model_validate(record)
    except ValidationError as exc:
        error = exc.errors(include_input=False)[0]
        field = next(iter(error["loc"]), None)
        label = field if field in Event.model_fields else "record"
        reason = {
            "missing": "required field missing",
            "extra_forbidden": "unexpected field",
            "model_type": "expected a JSON object",
        }.get(error["type"], "invalid field")
        if field in Event.model_fields and error["type"] != "missing":
            reason = {
                "windows_event_id": "expected integer 4624 or 4625",
                "account": "expected a fictional lab- account",
                "source_ip": "expected an approved documentation IPv4 address",
                "timestamp": "expected an ISO timestamp with timezone",
                "event_id": "expected demo- followed by 3 to 10 digits",
            }[field]
        raise InvalidSample(line, f"{label}: {reason}") from None


def ingest_sample():
    if SAMPLE.is_symlink() or SAMPLE.parent.is_symlink():
        raise InvalidSample(1, "sample must be a local file")
    inserted = processed = 0
    with SAMPLE.open("rb") as source, store.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        while raw := source.readline(4097):
            processed += 1
            if len(raw) > 4096 or processed > 1000:
                raise InvalidSample(processed, "sample size limit exceeded")
            event = parse_record(raw, processed)
            values = (
                event.timestamp.isoformat(timespec="microseconds"),
                event.windows_event_id, event.account, str(event.source_ip),
            )
            result = db.execute("""
                INSERT INTO security_events
                    (event_id, timestamp, windows_event_id, account, source_ip,
                     source_file, source_line)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(event_id) DO NOTHING
            """, (event.event_id, *values, SAMPLE_NAME, processed))
            if result.rowcount:
                inserted += 1
            else:
                existing = db.execute("""
                    SELECT timestamp, windows_event_id, account, source_ip
                    FROM security_events WHERE event_id = ?
                """, (event.event_id,)).fetchone()
                if tuple(existing) != values:
                    raise InvalidSample(processed, "event_id conflicts with existing data")
        if not processed:
            raise InvalidSample(1, "empty sample")
        created = detect(db)
    return Summary(processed=processed, inserted=inserted,
                   duplicates=processed - inserted, alerts_created=created)
