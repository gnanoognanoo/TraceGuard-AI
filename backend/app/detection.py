"""TG-AUTH-001 operates on stored, time-ordered synthetic failures."""

from datetime import datetime, timedelta
from hashlib import sha256

RULE_ID = "TG-AUTH-001"
NAME = "Repeated Failed Authentication"
WINDOW = timedelta(minutes=5)
THRESHOLD = 5


def episodes(db):
    """Split sorted failures only at a pair change or a gap over five minutes."""
    rows = db.execute("""
        SELECT account, source_ip, timestamp, event_id
        FROM security_events WHERE windows_event_id = 4625
        ORDER BY account, source_ip, timestamp, event_id
    """)
    episode = []
    for row in rows:
        now = datetime.fromisoformat(row["timestamp"])
        key = (row["account"], row["source_ip"])
        if episode and (key != previous_key or now - previous_time > WINDOW):
            yield episode
            episode = []
        episode.append(row)
        previous_key, previous_time = key, now
    if episode:
        yield episode


def qualifies(episode):
    """Any five consecutive failures must fit in one inclusive window."""
    for end in range(THRESHOLD - 1, len(episode)):
        start = end - THRESHOLD + 1
        elapsed = (datetime.fromisoformat(episode[end]["timestamp"])
                   - datetime.fromisoformat(episode[start]["timestamp"]))
        if elapsed <= WINDOW:
            return True
    return False


def detect(db):
    # Reuse existing IDs even if late data changes the first qualifying window.
    links = db.execute("""
        SELECT e.event_id, a.first_seen, a.alert_id
        FROM security_alerts a JOIN alert_event_evidence e USING (alert_id)
        WHERE a.rule_id = ?
        ORDER BY a.first_seen, a.alert_id
    """, (RULE_ID,))
    existing = {}
    for event_id, first_seen, alert_id in links:
        existing.setdefault(event_id, (first_seen, alert_id))

    created = 0
    for episode in episodes(db):
        if not qualifies(episode):
            continue
        first = episode[0]
        account, ip = first["account"], first["source_ip"]
        ids = [row["event_id"] for row in episode]
        prior = min((existing[i] for i in ids if i in existing), default=None)
        if prior:
            _, alert_id = prior
        else:
            fingerprint = "|".join([RULE_ID, account, ip, ids[0]])
            alert_id = sha256(fingerprint.encode()).hexdigest()
            created += 1
        explanation = (
            f"{len(ids)} failed logons (4625) for {account} from {ip} "
            "in this episode. At least 5 occurred within five minutes."
        )
        db.execute("""
            INSERT INTO security_alerts
                (alert_id, rule_id, name, account, source_ip, first_seen,
                 last_seen, explanation)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(alert_id) DO UPDATE SET
                last_seen = excluded.last_seen, explanation = excluded.explanation
            WHERE last_seen != excluded.last_seen OR explanation != excluded.explanation
        """, (alert_id, RULE_ID, NAME, account, ip, first["timestamp"],
              episode[-1]["timestamp"], explanation))
        db.executemany("""
            INSERT INTO alert_event_evidence (alert_id, event_id) VALUES (?, ?)
            ON CONFLICT(alert_id, event_id) DO NOTHING
        """, ((alert_id, item) for item in ids))
    return created
