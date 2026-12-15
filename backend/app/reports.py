"""Read one local SQLite snapshot. No report paths, model calls or persistent files."""

import base64
import json
import re
import subprocess
import threading
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from uuid import uuid4

from fastapi import HTTPException

from . import attack, detection, ingestion, investigation, store, wazuh
from .report_html import render

FRONTEND = Path(__file__).resolve().parents[2] / "frontend"
NODE = "/mnt/c/Program Files/nodejs/node.exe"
PRINTING = threading.Lock()
REVIEW = {
    "pending": "Pending human review",
    "accepted": "Human reviewed - accepted",
    "needs-review": "Further human review requested",
    "rejected": "Human reviewed - rejected",
}


def checked_review(db, alert_id, snapshot, review_id):
    row = db.execute("""
        SELECT * FROM investigations WHERE alert_id = ? AND (? IS NULL OR id = ?)
        ORDER BY id DESC LIMIT 1
    """, (alert_id, review_id, review_id)).fetchone()
    if row is None:
        if review_id is not None:
            raise HTTPException(404, "Investigation not found for this alert")
        return None
    if (not re.fullmatch(r"[a-z0-9._-]+:[a-z0-9._-]+", row["model"])
            or not re.fullmatch(r"[a-zA-Z0-9._-]+", row["prompt_version"])
            or (row["model_digest"] is not None
                and not re.fullmatch("[a-f0-9]{64}", row["model_digest"]))):
        raise ValueError
    current = json.loads(row["snapshot"], object_pairs_hook=wazuh.unique_keys) == snapshot
    status = row["review_status"]
    findings = None
    if not current:
        note = "Withheld because the investigation used an earlier evidence snapshot."
    elif row["validation"] != "verified":
        note = "Withheld because the investigation failed validation."
    elif status == "rejected":
        note = "Withheld because a human reviewer rejected the findings."
    else:
        _, findings = investigation.validate(row["findings"], investigation.prompt_facts(snapshot))
        if findings is None:
            raise ValueError
        note = findings.assessment
    return {
        "id": row["id"], "model": row["model"], "model_digest": row["model_digest"],
        "prompt_version": row["prompt_version"], "validation": row["validation"],
        "created_at": datetime.strptime(row["created_at"], "%Y-%m-%d %H:%M:%S").isoformat() + "Z",
        "evidence_current": current, "review_status": status, "review_label": REVIEW[status],
        "note": note, "findings": findings.model_dump() if findings else None,
    }


def native(db, alert_id, review_id):
    snapshot = investigation.evidence(db, alert_id, limit=1000)
    events = snapshot["events"]
    if any(not 1 <= event["source_line"] <= 1000 for event in events):
        raise ValueError
    first = events[0]
    review = checked_review(db, alert_id, snapshot, review_id)
    return {
        "source": "TraceGuard", "title": detection.NAME, "rule_id": snapshot["rule"],
        "account": first["account"], "source_ip": first["source_ip"],
        "executive_summary": (
            f"{len(events)} failed logons for {first['account']} from {first['source_ip']}. "
            "At least five failures occurred within five minutes. The cause is unknown."
        ),
        "verified_evidence": events, "mitre": snapshot["mapping"],
        "context": snapshot.get("context"),
        "timeline": [{"timestamp": e["timestamp"], "id": e["event_id"],
                      "activity": "Failed logon (4625)"} for e in events],
        "investigation": review,
        "defensive_recommendations": [
            "Check nearby successful logons and ask the account owner about the attempts.",
            "Review saved credentials for outdated entries before drawing conclusions.",
        ],
    }


def fixture_record(row):
    # Only project constants can select a file. Never join a persisted path.
    files = {p.name: p for p in (wazuh.SAMPLE, wazuh.MITRE_SAMPLE)}
    path = files.get(row["source_file"])
    if (path is None or path.resolve() != path or not path.is_file()
            or not 1 <= row["source_line"] <= 1000):
        raise ValueError
    with path.open("rb") as fixture:
        for _ in range(row["source_line"]):
            raw = fixture.readline(4097)
            if not raw or len(raw) > 4096:
                raise ValueError
    return wazuh.normalize(raw, row["source_line"], source_file=path.name)


def offline(db, alert_id, manager):
    row = db.execute("""
        SELECT w.*, m.mapping FROM wazuh_alerts w LEFT JOIN wazuh_mitre m USING(manager, alert_id)
        WHERE w.manager = ? AND w.alert_id = ?
    """, (manager, alert_id)).fetchone()
    if not row:
        raise HTTPException(404, "Offline alert not found")
    probe = row["source_file"] == wazuh.CAPTURE
    if probe:
        capture = db.execute("SELECT payload,run_id FROM wazuh_probe WHERE manager=? AND alert_id=?",
                             (manager, alert_id)).fetchone()
        if not capture or not isinstance(capture["payload"], bytes):
            raise ValueError
        original = wazuh.manager_record(capture["payload"], row["source_line"], capture["run_id"])
    else:
        original = fixture_record(row)
    values = dict(row)
    mapping = values.pop("mapping")
    values["mitre"] = (json.loads(mapping, object_pairs_hook=wazuh.unique_keys) if mapping
                       else attack.classify([], "wazuh.rule.mitre.id"))
    for field in ("agent", "groups"):
        values[field] = json.loads(values[field], object_pairs_hook=wazuh.unique_keys)
    alert = wazuh.ImportedAlert.model_validate(values)
    if alert != original:
        raise ValueError
    evidence = alert.model_dump(mode="json", exclude={"mitre"})
    return {
        "source": "Wazuh (manager test)" if probe else "Wazuh (offline)",
        "title": alert.description, "rule_id": alert.rule_id,
        "executive_summary": (
            f"One {'manager-generated synthetic' if probe else 'offline'} Wazuh alert "
            f"from {alert.agent.name} carries rule level "
            f"{alert.severity} of 16. This training record provides no independent session evidence."
        ),
        "verified_evidence": [evidence], "mitre": alert.mitre.model_dump(),
        "timeline": [{"timestamp": evidence["timestamp"], "id": alert_id,
                      "activity": "Wazuh alert recorded"}],
        "investigation": None,
        "defensive_recommendations": [
            "Review the rule and agent context. Corroborate the alert with independent "
            "evidence before any decision.",
        ],
    }


def snapshot(alert_id, *, manager=None, review_id=None):
    try:
        with store.connect() as db:
            db.execute("BEGIN")
            data = offline(db, alert_id, manager) if manager else native(db, alert_id, review_id)
        mapping = data["mitre"]
        techniques = [attack.BY_ID[i].model_dump() for i in mapping["known_ids"]]
    except (ValueError, TypeError, KeyError, OverflowError, RecursionError, OSError):
        raise HTTPException(409, "Evidence or investigation could not be validated") from None
    return {
        "schema_version": 1, "report_id": "TG-" + uuid4().hex,
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "synthetic": True, "confirmed_incident": False, "alert_id": alert_id,
        "techniques": techniques, **data,
        "limitations": (
            "Synthetic lab data only. No live monitoring. Technique tags suggest possible "
            "behavior. Neither a detection nor review acceptance establishes intent or compromise."
        ),
    }


def print_pdf(document):
    result = subprocess.run(
        [NODE, "render-report.mjs"], cwd=FRONTEND, input=document,
        capture_output=True, check=True, timeout=30,
    )
    if not result.stdout.startswith(b"%PDF-") or not result.stdout.rstrip().endswith(b"%%EOF"):
        raise ValueError("Incomplete PDF")
    return result.stdout


def export(alert_id, **options):
    if not PRINTING.acquire(blocking=False):
        raise HTTPException(429, "Another report is being prepared. Retry shortly.")
    try:
        report = snapshot(alert_id, **options)
        files = {
            "json": json.dumps(report, ensure_ascii=False, indent=2).encode(),
            "html": render(report).encode(),
        }
        try:
            files["pdf"] = print_pdf(files["html"])
        except (OSError, subprocess.SubprocessError, ValueError):
            # HTML and JSON remain useful on hosts without Windows Chrome.
            pass
        return {
            "report_id": report["report_id"], "generated_at": report["generated_at"],
            "artifacts": {
                ext: {"sha256": sha256(content).hexdigest(),
                      "base64": base64.b64encode(content).decode("ascii")}
                for ext, content in files.items()
            },
        }
    finally:
        PRINTING.release()
