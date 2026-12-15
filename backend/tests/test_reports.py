"""Synthetic report snapshots. Routine tests substitute only the PDF printer."""

import base64
import json
from datetime import datetime
from hashlib import sha256

import pytest
from fastapi.testclient import TestClient

from app import ingestion, investigation, ollama, reports, store, wazuh
from app.dashboard import dashboard
from app.report_html import render


@pytest.fixture
def lab(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "DATABASE", tmp_path / "reports.sqlite3")
    monkeypatch.setattr(ollama, "run", lambda *a: pytest.fail("Unexpected model access"))
    monkeypatch.setattr(reports, "print_pdf", lambda html: b"%PDF-test" + html + b"%%EOF")
    ingestion.ingest_sample()
    wazuh.ingest_sample()
    wazuh.ingest_sample(tagged=True)
    alert, = store.alerts()
    with TestClient(dashboard, base_url="http://127.0.0.1:8765", client=("127.0.0.1", 1234),
                    headers={"x-traceguard": "dashboard"}) as client:
        yield client, alert["alert_id"], "/api/v1/reports/traceguard/" + alert["alert_id"]


def saved(alert_id, status="pending"):
    with store.connect() as db:
        snapshot = investigation.evidence(db, alert_id)
        findings = investigation.prompt_facts(snapshot)
        findings.pop("elapsed_seconds")
        findings.update(
            assessment="Suspicious failure pattern. Review required.",
            uncertainty="These failures alone cannot establish intent or compromise.",
            defensive_recommendations=["Review nearby successful logons."],
            missing_evidence=["Account owner confirmation."],
        )
        return db.execute("""
            INSERT INTO investigations
            (alert_id, model, model_digest, prompt_version, snapshot, findings, validation, review_status)
            VALUES (?, 'mock:fixture', ?, 'test-v1', ?, ?, 'verified', ?)
        """, (alert_id, "a" * 64, json.dumps(snapshot), json.dumps(findings), status)).lastrowid


def unpack(response):
    assert response.status_code == 200
    bundle = response.json()
    decoded = {}
    for ext, file in bundle["artifacts"].items():
        decoded[ext] = base64.b64decode(file["base64"], validate=True)
        assert sha256(decoded[ext]).hexdigest() == file["sha256"]
    report = json.loads(decoded["json"])
    assert report["report_id"] == bundle["report_id"]
    assert report["report_id"].encode() in decoded["html"]
    assert datetime.fromisoformat(report["generated_at"]).utcoffset().total_seconds() == 0
    assert report["synthetic"] and not report["confirmed_incident"]
    return report, decoded


def test_evidence_only_and_checksums(lab):
    c, alert_id, route = lab
    report, files = unpack(c.post(route))
    assert set(files) == {"json", "html", "pdf"}
    assert report["alert_id"] == alert_id
    assert report["investigation"] is None
    assert report["mitre"]["known_ids"] == ["T1110"]
    assert [item["id"] for item in report["timeline"]] == store.alerts()[0]["event_ids"]
    assert [item["source_line"] for item in report["verified_evidence"]] == [1, 4, 6, 7, 8]
    assert c.post(route).json()["report_id"] != report["report_id"]


@pytest.mark.parametrize("status", ["pending", "needs-review", "rejected", "accepted"])
def test_review_provenance(lab, status):
    c, alert_id, route = lab
    rid = saved(alert_id, status)
    data, files = unpack(c.post(route))
    entry = data["investigation"]
    assert entry["model_digest"] == "a" * 64 and entry["prompt_version"] == "test-v1"
    assert entry["review_status"] == status and entry["id"] == rid
    assert entry["review_label"].encode() in files["html"]
    assert bool(entry["findings"]) == (status != "rejected")
    assert (b"Suspicious failure pattern" in files["html"]) == (status != "rejected")


def test_select_investigation_and_block_unknown(lab):
    c, alert_id, route = lab
    old = saved(alert_id, "accepted")
    new = saved(alert_id)
    assert unpack(c.post(route))[0]["investigation"]["id"] == new
    assert unpack(c.post(f"{route}/{old}"))[0]["investigation"]["id"] == old
    assert c.post(route + "/404").status_code == 404


def test_stale_or_tampered(lab):
    c, alert_id, route = lab
    saved(alert_id, "accepted")
    with store.connect() as db:
        db.execute("UPDATE investigations SET snapshot = '{}'")
    report, files = unpack(c.post(route))
    assert report["investigation"]["findings"] is None
    assert b"historical only" in files["html"]
    saved(alert_id)
    with store.connect() as db:
        db.execute("UPDATE investigations SET findings = '{}'")
    assert c.post(route).status_code == 409
    with store.connect() as db:
        db.execute("UPDATE security_events SET windows_event_id=4624 WHERE event_id='demo-001'")
    assert c.post(route).status_code == 409


def test_wazuh_provenance(lab):
    c, _, _ = lab
    for alert in c.get("/api/v1/wazuh/alerts").json():
        route = f"/api/v1/reports/wazuh/{alert['manager']}/{alert['alert_id']}"
        data, files = unpack(c.post(route))
        assert b"Wazuh (offline)" in files["html"]
        assert data["verified_evidence"][0]["evidence_sha256"] == alert["evidence_sha256"]
        assert data["mitre"] == alert["mitre"]
        assert data["investigation"] is None


@pytest.mark.parametrize("column", ["source_file", "evidence_sha256", "description"])
def test_altered_wazuh_rejected(lab, column):
    c, _, _ = lab
    with store.connect() as db:
        db.execute(f"UPDATE wazuh_alerts SET {column} = ?", ("../" + "x" * 61,))
    assert c.post("/api/v1/reports/wazuh/lab-manager/1767261600.101").status_code == 409


def test_no_paths_or_html(lab):
    c, alert_id, route = lab
    assert c.post(route, json={"path": "../data"}).status_code == 422
    assert c.post(route + "?path=elsewhere").status_code == 403
    assert c.post("/api/v1/reports/wazuh/test/file.txt").status_code == 403
    assert c.post("/api/v1/reports/traceguard/" + "0"*64).status_code == 404
    assert c.post(route, headers={"origin": "https://example.invalid"}).status_code == 403
    data = reports.snapshot(alert_id)
    data["title"] = "<script>alert('x')</script>"
    html = render(data)
    assert "<script>" not in html and "&lt;script&gt;" in html


def test_chrome_unavailable(lab, monkeypatch):
    def unavailable(_):
        raise FileNotFoundError
    monkeypatch.setattr(reports, "print_pdf", unavailable)
    c, _, route = lab
    _, files = unpack(c.post(route))
    assert set(files) == {"html", "json"}
