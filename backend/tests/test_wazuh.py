import json
from hashlib import sha256

import pytest
from fastapi.testclient import TestClient

from app import store, wazuh
from app.main import app

IMPORT = "/api/v1/wazuh/ingest-sample"
LIST = "/api/v1/wazuh/alerts"
LINES = wazuh.SAMPLE.read_bytes().splitlines()


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "DATABASE", tmp_path / "evidence.sqlite3")
    with TestClient(app) as session:
        yield session


@pytest.fixture
def sample(tmp_path, monkeypatch):
    path = tmp_path / wazuh.SAMPLE.name
    monkeypatch.setattr(wazuh, "SAMPLE", path)
    return path


def test_provenance_and_replay(client):
    assert client.get(LIST).json() == []
    response = client.post(IMPORT)
    assert response.status_code == 200
    assert response.json() == dict(source="wazuh", processed=3, inserted=3, duplicates=0)
    alerts = client.get(LIST).json()
    assert len(alerts) == 3
    for line, (row, raw) in enumerate(zip(alerts, LINES, strict=True), 1):
        original = json.loads(raw)
        assert row["source"] == "wazuh"
        assert row["source_file"] == wazuh.SAMPLE.name
        assert row["source_line"] == line
        assert row["evidence_sha256"] == sha256(raw).hexdigest()
        assert row["alert_id"] == original["id"]
        assert row["rule_id"] == original["rule"]["id"]
        assert row["severity"] == original["rule"]["level"]
        assert row["original_timestamp"] == original["timestamp"]
        assert row["agent"] == original["agent"]
        assert row["manager"] == original["manager"]["name"]
        assert row["location"] == original["location"]
        assert row["decoder"] == original["decoder"]["name"]
    assert alerts[1]["timestamp"] == "2026-01-01T10:01:00.250000Z"
    assert alerts[2]["firedtimes"] == 2
    assert client.post(IMPORT).json() == dict(source="wazuh", processed=3, inserted=0, duplicates=3)
    assert client.get(LIST).json() == alerts
    with store.connect() as db:
        assert db.execute("SELECT COUNT(*) FROM wazuh_alerts").fetchone()[0] == 3
        assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert not db.execute("PRAGMA foreign_key_check").fetchall()


def test_no_generated_events_or_double_counting(client):
    client.post(IMPORT)
    assert client.get("/api/v1/events").json() == []
    assert client.get("/api/v1/alerts").json() == []
    assert client.post("/api/v1/events/ingest-sample").json()["alerts_created"] == 1
    original, = client.get("/api/v1/alerts").json()
    assert original["source"] == "traceguard"
    assert len(original["event_ids"]) == 5
    assert client.post(IMPORT).json()["inserted"] == 0
    assert client.get("/api/v1/alerts").json() == [original]
    assert len(client.get("/api/v1/events").json()) == 9
    assert len(client.get(LIST).json()) == 3


@pytest.mark.parametrize("bad", [
    b"{invalid", b"\xff", b"{}", b'{"id":"a","id":"b"}', b"x" * 4097,
])
def test_malformed_batch_rolls_back(client, sample, bad):
    sample.write_bytes(LINES[0] + b"\n" + bad)
    response = client.post(IMPORT)
    assert response.status_code == 422
    assert response.json()["detail"]["line"] == 2
    assert client.get(LIST).json() == []


@pytest.mark.parametrize(("path", "value"), [
    ("id", None), ("rule.id", None), ("agent.name", None), ("timestamp", None),
    ("manager.name", None), ("rule.level", None), ("rule.level", 17),
    ("rule.level", -1), ("rule.level", True), ("rule.level", "3"),
    ("timestamp", "2026-01-01T00:00:00"), ("timestamp", "2026-02-30T00:00:00Z"),
    ("agent.ip", "127.0.0.1"), ("full_log", "private-value"),
])
def test_field_validation(client, sample, path, value):
    obj = json.loads(LINES[0])
    parent, _, field = path.rpartition(".")
    target = obj[parent] if parent else obj
    if value is None:
        del target[field]
    else:
        target[field] = value
    sample.write_text(json.dumps(obj))
    result = client.post(IMPORT)
    assert result.status_code == 422
    assert result.json()["detail"]["line"] == 1
    assert "private-value" not in result.text
    assert client.get(LIST).json() == []


def test_duplicate_content_and_identity_conflict(client, sample):
    obj = json.loads(LINES[0])
    sample.write_bytes(LINES[0] + b"\r\n" + json.dumps(obj, sort_keys=True).encode())
    assert client.post(IMPORT).json()["duplicates"] == 1
    original, = client.get(LIST).json()
    assert original["source_line"] == 1
    assert original["evidence_sha256"] == sha256(LINES[0]).hexdigest()
    obj["rule"]["level"] = 10
    sample.write_bytes(LINES[1] + b"\n" + json.dumps(obj).encode())
    assert client.post(IMPORT).status_code == 422
    assert client.get(LIST).json() == [original]


def test_identity_is_scoped_to_manager(client, sample):
    other = json.loads(LINES[0])
    other["manager"]["name"] = "lab-second"
    sample.write_bytes(LINES[0] + b"\n" + json.dumps(other).encode())
    assert client.post(IMPORT).json()["inserted"] == 2


def test_fixed_local_input_only(client):
    assert client.post(IMPORT, params={"path": "other"}).status_code == 422
    assert client.post(IMPORT, json={"file": "other"}).status_code == 422
    assert client.post(IMPORT, headers={"Origin": "https://example.invalid"}).status_code == 403
    assert client.get(LIST).json() == []


def test_no_symlink_input(client, sample):
    sample.symlink_to(sample.parent / "other.jsonl")
    assert client.post(IMPORT).status_code == 422
    assert client.get(LIST).json() == []


def test_import_preserves_existing_native_evidence(client):
    client.post("/api/v1/events/ingest-sample")
    before = client.get("/api/v1/alerts").json()
    assert len(before) == 1
    assert client.post(IMPORT).json()["inserted"] == 3
    assert client.get("/api/v1/alerts").json() == before
    with store.connect() as db:
        assert db.execute("SELECT COUNT(*) FROM alert_event_evidence").fetchone()[0] == 5
