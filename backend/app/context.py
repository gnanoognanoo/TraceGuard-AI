"""Closed fictional sources. IDs are local to one alert and independent of values."""

import hashlib
import json
from datetime import datetime, timedelta

from .ollama import AIError

# Minutes relative to the first failure, source, familiar, concerning, inconclusive.
SOURCES = {
    "history": (-60, "login archive", "usual network", "first network visit", "shared gateway"),
    "device": (-5, "fleet registry", "managed device", "unregistered device", "enrollment pending"),
    "session": (5, "session broker", "hardware key verified", "MFA denied", "session expired"),
    "account": (6, "account audit", "scheduled sync", "recovery address changed", "profile viewed"),
    "observation": (7, "endpoint log", "signed updater retry", "credential store warning", "client restart"),
}


def bundle(anchor, values):
    records, missing, conflicts = [], [], []
    for kind, (minutes, source, *options) in SOURCES.items():
        value = values.get(kind)
        if value is None:
            missing.append(kind)
            continue
        if value not in options:
            raise ValueError("Unknown observation")
        stamp = (datetime.fromisoformat(anchor) + timedelta(minutes=minutes)).isoformat()
        records.append(dict(id=f"c{len(records)+1}", kind=kind, value=value,
                            timestamp=stamp, source=source))
        if kind == "device" and values.get("secondary"):
            if values["secondary"] not in options:
                raise ValueError("Unknown secondary observation")
            records.append(dict(id=f"c{len(records)+1}", kind=kind, value=values["secondary"],
                                timestamp=stamp, source="inventory mirror"))
            if value != values["secondary"]:
                conflicts.append(kind)
    if values.keys() - SOURCES.keys() - {"secondary"} or ("secondary" in values and not values.get("device")):
        raise ValueError("Invalid source")
    return dict(records=records, missing=missing, conflicts=conflicts)


def checksum(alert, data):
    return hashlib.sha256(json.dumps([alert, data], sort_keys=True).encode()).hexdigest()


def attach(db, alert, values):
    anchor = db.execute("SELECT first_seen FROM security_alerts WHERE alert_id=?", (alert,)).fetchone()[0]
    data = bundle(anchor, values)
    db.execute("""INSERT INTO synthetic_context VALUES (?, ?, ?)
                  ON CONFLICT(alert_id) DO NOTHING""",
               (alert, json.dumps(data), checksum(alert, data)))
    if read(db, alert) != data:
        raise AIError(409, "Context already exists with different evidence")
    return data


def read(db, alert):
    row = db.execute("""SELECT payload, digest, first_seen FROM synthetic_context
                        JOIN security_alerts USING(alert_id) WHERE alert_id=?""", (alert,)).fetchone()
    if row is None:
        return None
    try:
        data = json.loads(row["payload"])
        values = {("secondary" if r["source"] == "inventory mirror" else r["kind"]): r["value"]
                  for r in data["records"]}
        if checksum(alert, data) == row["digest"] and data == bundle(row["first_seen"], values):
            return data
    except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
        pass
    raise AIError(409, "Context provenance check failed")


def signals(data):
    """One vote per source family. No double counting inventory mirrors."""
    votes = {}
    for r in data["records"]:
        kind = r["kind"]
        if kind not in data["conflicts"]:
            votes[kind] = (1, -1, 0)[SOURCES[kind][2:].index(r["value"])]
    return sum(votes.values())


def baseline(data):
    score = signals(data)
    if data["conflicts"] or abs(score) < 2:
        return "ambiguous"
    return "benign" if score > 0 else "suspicious"


def sample(db):
    row = db.execute("""SELECT a.alert_id FROM security_alerts a
        JOIN alert_event_evidence l USING(alert_id)
        WHERE account='lab-lumen' AND source_ip='192.0.2.17'
        AND first_seen='2026-01-01T10:00:00.000000+00:00'
        GROUP BY a.alert_id HAVING count(*)=5 AND
        sum(event_id IN ('demo-001','demo-004','demo-006','demo-007','demo-008'))=5""").fetchone()
    if row is None:
        raise AIError(409, "Import the original Windows sample first")
    return attach(db, row[0], dict(history="usual network", device="managed device",
                                   secondary="unregistered device", session="hardware key verified",
                                   observation="client restart"))

