"""Evidence-bound investigation of synthetic TG-AUTH-001 alerts."""

import json
import threading
from datetime import datetime, timedelta
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from . import attack, context, detection, ollama, store
from .models import SAMPLE_NAME, StoredEvent
from .ollama import AIError
from .wazuh import unique_keys

BUSY = threading.Lock()
MAX_EVENTS = 20

Check = Literal[
    "Review nearby successful logons.",
    "Check for stale saved credentials.",
    "Verify whether the account owner expected these attempts.",
]
Gap = Literal[
    "Account owner confirmation.",
    "Device activity around the failures.",
    "Correlated session outcomes.",
]


Assessment = Literal[
    "Possible benign retries. Review required.",
    "Suspected repeated authentication failures. Review required.",
    "Suspicious failure pattern. Review required.",
]
ReviewStatus = Literal["pending", "accepted", "rejected", "needs-review"]


class Review(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: ReviewStatus


class Findings(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    incident_summary: str
    supporting_evidence_ids: list[str] = Field(min_length=5, max_length=MAX_EVENTS)
    suspected_mitre_techniques: list[str] = Field(min_length=1, max_length=1)
    assessment: Assessment
    uncertainty: Literal["These failures alone cannot establish intent or compromise."]
    defensive_recommendations: list[Check] = Field(min_length=1, max_length=1)
    missing_evidence: list[Gap] = Field(min_length=1, max_length=1)


class ContextFindings(Findings):
    context_ids: list[str]
    missing_evidence: list[Literal["Account owner confirmation."]] = Field(min_length=1, max_length=1)


class Investigation(Findings):
    context: dict | None = None
    context_ids: list[str] | None = None
    investigation_id: int
    verified_facts: list[StoredEvent]
    interpretation: Literal["benign", "ambiguous", "suspicious"]
    unknown: Literal["Intent and compromise remain unknown."] = "Intent and compromise remain unknown."
    alert_id: str
    model: str
    confirmed_incident: Literal[False] = False


def evidence(db, alert_id, *, limit=MAX_EVENTS):
    """Verify every link and the rule threshold before constructing a prompt."""
    alert = db.execute(
        "SELECT rule_id, account, source_ip FROM security_alerts WHERE alert_id = ?",
        (alert_id,),
    ).fetchone()
    if alert is None:
        raise AIError(404, "Alert not found")
    rows = db.execute("""
        SELECT e.* FROM alert_event_evidence link
        LEFT JOIN security_events e ON e.event_id = link.event_id
        WHERE link.alert_id = ? ORDER BY e.timestamp, e.event_id LIMIT ?
    """, (alert_id, limit + 1)).fetchall()
    if alert["rule_id"] != detection.RULE_ID or len(rows) > limit:
        raise AIError(409, "Unsupported alert type or evidence count")
    try:
        events = [StoredEvent.model_validate(dict(row)) for row in rows]
    except ValidationError:
        raise AIError(409, "Invalid stored evidence") from None
    if not detection.qualifies(rows) or any(
        e.windows_event_id != 4625 or e.source_file != SAMPLE_NAME
        or e.account != alert["account"] or str(e.source_ip) != alert["source_ip"]
        for e in events
    ):
        raise AIError(409, "Evidence does not support this rule")
    if any(not timedelta(0) <= b.timestamp - a.timestamp <= detection.WINDOW
           for a, b in zip(events, events[1:])):
        raise AIError(409, "Inconsistent evidence window")
    data = context.read(db, alert_id)
    return {
        **({"context": data} if data else {}),
        "events": [dict(row) for row in rows],
        "rule": alert["rule_id"],
        "mapping": attack.for_rule(alert["rule_id"]).model_dump(),
        "elapsed_seconds": (events[-1].timestamp - events[0].timestamp).total_seconds(),
    }


def prompt_facts(snapshot):
    events = snapshot["events"]
    extra = {}
    if data := snapshot.get("context"):
        extra = dict(context_ids=[r["id"] for r in data["records"]],
                     observations=[{k: r[k] for k in ("id", "kind", "value")} for r in data["records"]],
                     missing=data["missing"], conflicts=data["conflicts"])
    return {
        **extra,
        "incident_summary": (
            f"{len(events)} failed logons for one account and source in the synthetic sample."
        ),
        "supporting_evidence_ids": [e["event_id"] for e in events],
        "suspected_mitre_techniques": snapshot["mapping"]["known_ids"],
        "elapsed_seconds": snapshot["elapsed_seconds"],
    }


def schema_for(facts):
    schema = (ContextFindings if "context_ids" in facts else Findings).model_json_schema()
    if "context_ids" in facts:
        ids = facts["context_ids"]
        schema["properties"]["context_ids"].update(minItems=len(ids), maxItems=len(ids))
        if ids:
            schema["properties"]["context_ids"]["items"]["enum"] = ids
    fields = schema["properties"]
    fields["incident_summary"]["enum"] = [facts["incident_summary"]]
    for key in ("supporting_evidence_ids", "suspected_mitre_techniques"):
        fields[key]["items"]["enum"] = facts[key]
        fields[key]["minItems"] = fields[key]["maxItems"] = len(facts[key])
    return schema


def validate(content, facts):
    """Never retain rejected model text. Treat invented fields as unsupported."""
    try:
        obj = json.loads(content, object_pairs_hook=unique_keys)
    except (ValueError, RecursionError):
        return "invalid", None
    model = ContextFindings if "context_ids" in facts else Findings
    if not isinstance(obj, dict) or model.model_fields.keys() - obj.keys():
        return "invalid", None
    if obj.keys() - model.model_fields.keys():
        return "unsupported", None
    if model is ContextFindings and obj["context_ids"] != facts["context_ids"]:
        return "unsupported", None
    for key in ("incident_summary", "supporting_evidence_ids", "suspected_mitre_techniques"):
        if obj[key] != facts[key]:
            return "unsupported", None
    for key in ("defensive_recommendations", "missing_evidence"):
        if not isinstance(obj[key], list) or len(obj[key]) != 1:
            return "invalid", None
    try:
        result = model.model_validate(obj)
        if model is ContextFindings and interpretation(result) != "ambiguous":
            # Reject unsupported certainty. Never convert rejection into credit for deferring.
            data = dict(records=facts["observations"], conflicts=facts["conflicts"])
            if data["conflicts"] or abs(context.signals(data)) < 2:
                return "unsupported", None
    except ValidationError:
        return "unsupported", None
    return "verified", result


def interpretation(findings):
    return {
        "Possible benign retries. Review required.": "benign",
        "Suspected repeated authentication failures. Review required.": "ambiguous",
        "Suspicious failure pattern. Review required.": "suspicious",
    }[findings.assessment]


def current_snapshot(db, alert_id):
    try:
        return evidence(db, alert_id)
    except AIError:
        return None


def investigate(alert_id, client, database=None):
    if not BUSY.acquire(blocking=False):
        raise AIError(429, "Another investigation is running")
    try:
        with store.connect(database) as db:
            db.execute("BEGIN")
            snapshot = evidence(db, alert_id)
        facts = prompt_facts(snapshot)
        if "context" in snapshot:
            client.prompt_version = ollama.CONTEXT_VERSION
        times = [datetime.fromisoformat(e["timestamp"]) for e in snapshot["events"]]
        client.offsets = [(timestamp - times[0]).total_seconds() for timestamp in times]
        try:
            content = client.generate(facts, schema_for(facts))
        except AIError as exc:
            if exc.code != 502:
                raise
            validation, findings = "invalid", None
        else:
            validation, findings = validate(content, facts)
        # Hold the write lock only for rechecking and recording the snapshot.
        with store.connect(database) as db:
            db.execute("BEGIN IMMEDIATE")
            if current_snapshot(db, alert_id) != snapshot:
                validation, findings = "stale", None
            row = db.execute("""
                INSERT INTO investigations
                    (alert_id, model, model_digest, prompt_version, snapshot, findings, validation)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (alert_id, client.model, client.digest, client.prompt_version, json.dumps(snapshot),
                  findings.model_dump_json() if findings else None, validation))
            review_id = row.lastrowid
        if validation == "stale":
            raise AIError(409, "Evidence changed during review")
        if findings is None:
            raise AIError(502, f"Investigation rejected ({validation})")
        return Investigation(
            investigation_id=review_id, verified_facts=snapshot["events"],
            interpretation=interpretation(findings), alert_id=alert_id,
            model=client.model, context=snapshot.get("context"), **findings.model_dump(),
        )
    finally:
        BUSY.release()


def history(alert_id, database=None):
    with store.connect(database) as db:
        db.execute("BEGIN")
        rows = db.execute("""
            SELECT * FROM investigations WHERE alert_id = ? ORDER BY id DESC LIMIT 100
        """, (alert_id,)).fetchall()
        latest = current_snapshot(db, alert_id)
        result = []
        for row in rows:
            snapshot = json.loads(row["snapshot"])
            findings = None
            if row["findings"] is not None:
                _, findings = validate(row["findings"], prompt_facts(snapshot))
                if findings is None:
                    raise AIError(409, "Invalid stored investigation")
            result.append({
                **row, "snapshot": snapshot,
                "evidence_current": latest == snapshot,
                "findings": findings.model_dump() if findings else None,
                "interpretation": interpretation(findings) if findings else None,
            })
        return result


def review(review_id, decision):
    with store.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT * FROM investigations WHERE id = ?", (review_id,)).fetchone()
        if row is None:
            raise AIError(404, "Investigation not found")
        if decision.status == "accepted":
            snapshot = json.loads(row["snapshot"])
            if (row["validation"] != "verified"
                    or current_snapshot(db, row["alert_id"]) != snapshot
                    or validate(row["findings"], prompt_facts(snapshot))[0] != "verified"):
                raise AIError(409, "Only current verified investigations may be accepted")
        db.execute("UPDATE investigations SET review_status = ? WHERE id = ?",
                   (decision.status, review_id))
    return {"id": review_id, "review_status": decision.status}
