import json
from hashlib import sha256

import pytest
from fastapi.testclient import TestClient

from app import attack, store, wazuh
from app.main import app

CATALOG = "/api/v1/mitre/techniques"
IMPORT = "/api/v1/wazuh/ingest-mitre-sample"
WAZUH = "/api/v1/wazuh/alerts"
NATIVE = "/api/v1/alerts"


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "DATABASE", tmp_path / "test.sqlite3")
    with TestClient(app) as session:
        yield session


def test_offline_read_only_catalog(client):
    catalog = client.get(CATALOG).json()
    assert catalog["version"] == "20.1"
    assert catalog["revision"] == 1
    assert len(catalog["techniques"]) == 3
    for technique in catalog["techniques"]:
        path = f"{CATALOG}/{technique['id']}"
        assert client.get(path).json() == technique
        assert technique["url"].startswith("https://attack.mitre.org/techniques/")
        assert client.post(path).status_code == 405
    assert client.get(CATALOG + "/T1110.001").json()["name"] == "Password Guessing"
    assert client.get(CATALOG + "/T9999").status_code == 404
    assert client.get(CATALOG + "/T1110.01").status_code == 422
    assert client.post(CATALOG).status_code == 405
    assert not store.DATABASE.exists()


def test_native_mapping_leaves_evidence_intact(client):
    client.post("/api/v1/events/ingest-sample")
    alert, = client.get(NATIVE).json()
    assert alert["rule_id"] == "TG-AUTH-001"
    assert alert["mitre"]["known_ids"] == ["T1110"]
    assert alert["mitre"]["assessment"] == "suspected"
    assert alert["mitre"]["confirmed_incident"] is False
    assert alert["mitre"]["provenance"] == "traceguard.rule"
    assert len(alert["event_ids"]) == 5
    assert client.get(f"{NATIVE}/{alert['alert_id']}").json() == alert
    assert attack.for_rule("unmapped").status == "missing"


def test_tagged_import_replay_and_original_sample(client):
    assert client.post("/api/v1/wazuh/ingest-sample").json()["inserted"] == 3
    old = client.get(WAZUH).json()
    assert all(a["mitre"]["status"] == "missing" for a in old)
    assert client.post(IMPORT).json()["inserted"] == 3
    records = client.get(WAZUH).json()
    assert records[:3] == old
    known, unknown, mixed = records[3:]
    assert known["mitre"]["known_ids"] == ["T1110.001"]
    assert unknown["mitre"]["status"] == "unknown"
    assert unknown["mitre"]["assessment"] == "unassessed"
    assert mixed["mitre"]["status"] == "mixed"
    assert mixed["mitre"]["known_ids"] == ["T1078"]
    assert mixed["mitre"]["unknown_ids"] == ["T9999"]
    for row, raw in zip(records[3:], wazuh.MITRE_SAMPLE.read_bytes().splitlines(), strict=True):
        assert row["source_file"] == wazuh.MITRE_SAMPLE.name
        assert row["evidence_sha256"] == sha256(raw).hexdigest()
        assert row["mitre"]["provenance"] == "wazuh.rule.mitre.id"
        assert row["mitre"]["catalog_version"] == "20.1"
        assert not row["mitre"]["confirmed_incident"]
    assert client.post(IMPORT).json()["duplicates"] == 3
    assert client.get(WAZUH).json() == records
    assert client.get(NATIVE).json() == []
    with store.connect() as db:
        assert db.execute("SELECT COUNT(*) FROM wazuh_mitre").fetchone()[0] == 3
        assert not db.execute("PRAGMA foreign_key_check").fetchall()
        assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"


@pytest.mark.parametrize("bad", [
    None, "T1110", [1234], ["T1110.1"], ["T1110\n"], ["t1110"],
    ["T1110", "private-value"], ["T1110"] * 33,
])
def test_bad_tags_rollback_and_redaction(client, tmp_path, monkeypatch, bad):
    first, second, _ = wazuh.MITRE_SAMPLE.read_text().splitlines()
    obj = json.loads(second)
    obj["rule"]["mitre"]["id"] = bad
    path = tmp_path / "bad.jsonl"
    path.write_text(first + "\n" + json.dumps(obj))
    monkeypatch.setattr(wazuh, "MITRE_SAMPLE", path)
    response = client.post(IMPORT)
    assert response.status_code == 422
    assert response.json()["detail"]["line"] == 2
    assert "private-value" not in response.text
    assert client.get(WAZUH).json() == []
    with store.connect() as db:
        assert db.execute("SELECT COUNT(*) FROM wazuh_mitre").fetchone()[0] == 0


def test_repeated_ids_and_conflicts(client, tmp_path, monkeypatch):
    obj = json.loads(wazuh.MITRE_SAMPLE.read_text().splitlines()[0])
    path = tmp_path / "tags.jsonl"
    monkeypatch.setattr(wazuh, "MITRE_SAMPLE", path)
    obj["rule"]["mitre"]["id"] = ["T1110", "T1110"]
    path.write_text(json.dumps(obj))
    assert client.post(IMPORT).json()["inserted"] == 1
    original, = client.get(WAZUH).json()
    assert original["mitre"]["known_ids"] == ["T1110"]
    obj["rule"]["mitre"]["id"] = ["T1078"]
    path.write_text(json.dumps(obj))
    assert client.post(IMPORT).status_code == 422
    assert client.get(WAZUH).json() == [original]


def test_fixed_sample_only(client):
    assert client.post(IMPORT, params={"path": "other"}).status_code == 422
    assert client.post(IMPORT, json={"id": "T1110"}).status_code == 422
    assert client.get(WAZUH).json() == []
