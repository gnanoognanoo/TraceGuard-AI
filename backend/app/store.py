"""SQLite storage. Each operation owns and closes its connection."""

import json
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path

from . import attack, context

DATA = Path(__file__).resolve().parents[2] / "data"
DATABASE = DATA / "traceguard.sqlite3"

SCHEMA = """
CREATE TABLE IF NOT EXISTS security_events (
    event_id TEXT PRIMARY KEY NOT NULL,
    timestamp TEXT NOT NULL,
    windows_event_id INTEGER NOT NULL CHECK (windows_event_id IN (4624, 4625)),
    account TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    source_file TEXT NOT NULL,
    source_line INTEGER NOT NULL CHECK (source_line > 0)
);
CREATE INDEX IF NOT EXISTS failures_by_pair
    ON security_events(account, source_ip, timestamp, event_id)
    WHERE windows_event_id = 4625;
CREATE INDEX IF NOT EXISTS event_time ON security_events(timestamp, event_id);
CREATE TABLE IF NOT EXISTS security_alerts (
    alert_id TEXT PRIMARY KEY NOT NULL,
    rule_id TEXT NOT NULL,
    name TEXT NOT NULL,
    account TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    explanation TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS alert_time ON security_alerts(last_seen, alert_id);
CREATE TABLE IF NOT EXISTS alert_event_evidence (
    alert_id TEXT NOT NULL REFERENCES security_alerts(alert_id),
    event_id TEXT NOT NULL REFERENCES security_events(event_id),
    PRIMARY KEY (alert_id, event_id)
);
CREATE INDEX IF NOT EXISTS evidence_event ON alert_event_evidence(event_id);
CREATE TABLE IF NOT EXISTS synthetic_context (
    alert_id TEXT PRIMARY KEY NOT NULL REFERENCES security_alerts(alert_id),
    payload TEXT NOT NULL CHECK(json_valid(payload)),
    digest TEXT NOT NULL CHECK(length(digest)=64)
);
CREATE TABLE IF NOT EXISTS investigations (
    id INTEGER PRIMARY KEY,
    alert_id TEXT NOT NULL REFERENCES security_alerts(alert_id),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    model TEXT NOT NULL,
    model_digest TEXT,
    prompt_version TEXT NOT NULL,
    snapshot TEXT NOT NULL CHECK(json_valid(snapshot)),
    findings TEXT CHECK(findings IS NULL OR json_valid(findings)),
    validation TEXT NOT NULL CHECK(validation IN ('verified','unsupported','invalid','stale')),
    review_status TEXT NOT NULL DEFAULT 'pending'
        CHECK(review_status IN ('pending','accepted','rejected','needs-review')),
    CHECK((validation = 'verified') = (findings IS NOT NULL)),
    CHECK(validation = 'verified' OR review_status != 'accepted')
);
CREATE INDEX IF NOT EXISTS investigations_alert ON investigations(alert_id, id);
CREATE TABLE IF NOT EXISTS wazuh_alerts (
    manager TEXT NOT NULL,
    alert_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    severity INTEGER NOT NULL CHECK (severity BETWEEN 0 AND 16),
    timestamp TEXT NOT NULL,
    original_timestamp TEXT NOT NULL,
    agent TEXT NOT NULL CHECK (json_valid(agent)),
    description TEXT NOT NULL,
    firedtimes INTEGER NOT NULL,
    groups TEXT NOT NULL CHECK (json_valid(groups)),
    decoder TEXT NOT NULL,
    location TEXT NOT NULL,
    source_file TEXT NOT NULL,
    source_line INTEGER NOT NULL CHECK (source_line > 0),
    evidence_sha256 TEXT NOT NULL CHECK (length(evidence_sha256) = 64),
    PRIMARY KEY (manager, alert_id)
);
CREATE INDEX IF NOT EXISTS wazuh_time ON wazuh_alerts(timestamp, manager, alert_id);
CREATE TABLE IF NOT EXISTS wazuh_probe (
    manager TEXT NOT NULL CHECK(manager='lab-tg-manager'),
    alert_id TEXT NOT NULL,
    payload BLOB NOT NULL CHECK(length(payload) BETWEEN 1 AND 4096),
    run_id TEXT NOT NULL UNIQUE CHECK(length(run_id)=32),
    PRIMARY KEY(manager, alert_id),
    FOREIGN KEY(manager, alert_id) REFERENCES wazuh_alerts(manager, alert_id)
);
CREATE TABLE IF NOT EXISTS wazuh_mitre (
    manager TEXT NOT NULL,
    alert_id TEXT NOT NULL,
    mapping TEXT NOT NULL CHECK (json_valid(mapping)),
    PRIMARY KEY (manager, alert_id),
    FOREIGN KEY (manager, alert_id) REFERENCES wazuh_alerts(manager, alert_id)
);
"""


@contextmanager
def connect(database=None):
    with closing(sqlite3.connect(database or DATABASE)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        db.executescript(SCHEMA)
        with db:
            yield db


def events():
    with connect() as db:
        return [dict(row) for row in db.execute(
            "SELECT * FROM security_events ORDER BY timestamp, event_id"
        )]


class AlertConflict(ValueError):
    """An existing source ID was submitted with different alert content."""


def insert_wazuh(db, alert):
    """Keep first-import provenance. Reject conflicting reuse of an identity."""
    values = alert.model_dump(exclude={"source", "mitre", "origin"})
    values["timestamp"] = alert.timestamp.isoformat(timespec="microseconds")
    for field in ("agent", "groups"):
        values[field] = json.dumps(values[field], sort_keys=True)
    result = db.execute("""
        INSERT INTO wazuh_alerts (
            manager, alert_id, rule_id, severity, timestamp, original_timestamp,
            agent, description, firedtimes, groups, decoder, location,
            source_file, source_line, evidence_sha256
        ) VALUES (
            :manager, :alert_id, :rule_id, :severity, :timestamp, :original_timestamp,
            :agent, :description, :firedtimes, :groups, :decoder, :location,
            :source_file, :source_line, :evidence_sha256
        ) ON CONFLICT(manager, alert_id) DO NOTHING
    """, values)
    if result.rowcount:
        if alert.mitre.status != "missing":
            db.execute(
                "INSERT INTO wazuh_mitre (manager, alert_id, mapping) VALUES (?, ?, ?)",
                (alert.manager, alert.alert_id, alert.mitre.model_dump_json()),
            )
        return True
    prior = db.execute("""
        SELECT * FROM wazuh_alerts WHERE manager = :manager AND alert_id = :alert_id
    """, values).fetchone()
    provenance = {"source_file", "source_line", "evidence_sha256"}
    if any(prior[k] != v for k, v in values.items() if k not in provenance):
        raise AlertConflict("conflicting Wazuh alert identity")
    # Compare the supplied IDs independently of future catalog revisions.
    stored = db.execute("""
        SELECT mapping FROM wazuh_mitre WHERE manager = :manager AND alert_id = :alert_id
    """, values).fetchone()
    prior_ids = set()
    if stored:
        mapping = attack.Mapping.model_validate_json(stored["mapping"])
        prior_ids.update(mapping.known_ids + mapping.unknown_ids)
    if prior_ids != set(alert.mitre.known_ids + alert.mitre.unknown_ids):
        raise AlertConflict("conflicting Wazuh technique identifiers")
    return False


def wazuh_alerts():
    with connect() as db:
        rows = db.execute("""
            SELECT w.*, m.mapping FROM wazuh_alerts w
            LEFT JOIN wazuh_mitre m USING (manager, alert_id)
            ORDER BY w.timestamp, w.manager, w.alert_id
        """)
        return [
            {**row, "agent": json.loads(row["agent"]), "groups": json.loads(row["groups"]),
             "mitre": json.loads(row["mapping"]) if row["mapping"]
             else attack.classify([], "wazuh.rule.mitre.id")}
            for row in rows
        ]


def alerts(alert_id=None):
    query = "SELECT * FROM security_alerts"
    params = ()
    if alert_id is not None:
        query += " WHERE alert_id = ?"
        params = (alert_id,)
    else:
        # Late evidence can join two prior episodes. Preserve both historical
        # detail URLs but list only the earliest alert sharing that evidence.
        query += """
            AS a WHERE NOT EXISTS (
                SELECT 1 FROM alert_event_evidence own
                JOIN alert_event_evidence other USING (event_id)
                JOIN security_alerts b ON b.alert_id = other.alert_id
                WHERE own.alert_id = a.alert_id
                  AND (b.rule_id, b.account, b.source_ip) =
                      (a.rule_id, a.account, a.source_ip)
                  AND (b.first_seen, b.alert_id) < (a.first_seen, a.alert_id)
            )
        """
    with connect() as db:
        result = []
        for row in db.execute(query + " ORDER BY last_seen DESC, alert_id", params):
            evidence = db.execute("""
                SELECT e.event_id FROM alert_event_evidence AS link
                JOIN security_events AS e ON e.event_id = link.event_id
                WHERE link.alert_id = ? ORDER BY e.timestamp, e.event_id
            """, (row["alert_id"],))
            result.append({**row, "event_ids": [item[0] for item in evidence],
                           "context": context.read(db, row["alert_id"])})
        return result
