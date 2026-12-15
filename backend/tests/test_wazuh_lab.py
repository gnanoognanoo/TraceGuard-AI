"""Contract tests only. No Docker, telemetry collection or network requests."""
import json
from hashlib import sha256
from xml.etree import ElementTree

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

import wazuh_lab as lab
from app import reports, store, wazuh
from app.main import app
from app.report_html import render

RAW = (lab.LAB / "mock-alert.json").read_bytes().strip()
PROBE = json.loads(RAW)
RUN = PROBE["data"]["traceguard_run"]


@pytest.fixture
def db_path(monkeypatch, tmp_path):
    monkeypatch.setattr(store, "DATABASE", tmp_path / "manager.db")


def test_capture_report_replay_and_offline_separation(db_path):
    with store.connect() as db:
        assert wazuh.capture(db, RAW, 8, RUN)
        assert not wazuh.capture(db, RAW, 9, RUN)
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []
    with TestClient(app) as c:
        assert c.post("/api/v1/wazuh/ingest-sample").json()["inserted"] == 3
        alerts = c.get("/api/v1/wazuh/alerts").json()
        assert len(alerts) == 4
        test, = [a for a in alerts if a["origin"] == "manager-test"]
        assert test["source_line"] == 8
        assert test["evidence_sha256"] == sha256(RAW).hexdigest()
        assert test["original_timestamp"] == PROBE["timestamp"]
        assert test["agent"] == PROBE["agent"]
        assert test["alert_id"] == PROBE["id"]
        assert not c.get("/api/v1/events").json()
    report = reports.snapshot(PROBE["id"], manager=wazuh.LAB)
    assert report["source"] == "Wazuh (manager test)"
    assert "manager-generated synthetic" in render(report)
    with store.connect() as db:
        db.execute("UPDATE wazuh_probe SET payload=?", (b"{}",))
    with pytest.raises(HTTPException) as exc:
        reports.snapshot(PROBE["id"], manager=wazuh.LAB)
    assert exc.value.status_code == 409


@pytest.mark.parametrize("change", [
    {"full_log": "{}"}, {"extra": "unknown"}, {"location": "other"},
    {"agent": {"name": "lab-other", "id": "000"}},
    {"manager": {"name": "lab-other"}}, {"rule": {**PROBE["rule"], "id": "1"}},
])
def test_unrelated_records_rejected(change):
    with pytest.raises(ValueError):
        wazuh.manager_record(json.dumps({**PROBE, **change}).encode(), 1, RUN)


def test_identity_conflicts_and_replay_nonce(db_path):
    with pytest.raises(ValueError):
        wazuh.manager_record(RAW, 1, "0"*32)
    with store.connect() as db:
        wazuh.capture(db, RAW, 1, RUN)
        with pytest.raises(store.AlertConflict):
            wazuh.capture(db, RAW.replace(b"12:01:", b"12:02:"), 1, RUN)
    with pytest.raises(ValueError):
        wazuh.normalize(RAW, 1)


def test_restrict_official_layout():
    services = {key: dict(image="wazuh/"+key.replace(".", "-")+":"+lab.VERSION,
                          ports=["443:5601"], environment={}, volumes=[])
                for key in [lab.MANAGER, lab.INDEXER, lab.DASHBOARD]}
    plan = lab.restrict({"services": services}, "test-a", "test-b", "test-c")
    assert plan["networks"]["default"]["internal"]
    assert [s["ports"] for s in services.values() if "ports" in s] == [["127.0.0.1:8443:5601"]]
    assert all(s["restart"] == "no" for s in services.values())
    assert services[lab.DASHBOARD]["environment"]["API_PASSWORD"] == "test-c"
    services[lab.INDEXER]["image"] = "other"
    with pytest.raises(ValueError):
        lab.restrict(plan, "", "", "")


def test_fixed_source():
    config = ElementTree.parse(lab.LAB / "manager.xml")
    assert [e.text for e in config.findall("localfile/location")] == [PROBE["location"]]
    assert config.findtext("active-response/disabled") == "yes"
    rule = ElementTree.parse(lab.LAB / "rule.xml").find("rule")
    assert rule.get("id") == PROBE["rule"]["id"]
    assert rule.findtext("description") == PROBE["rule"]["description"]
