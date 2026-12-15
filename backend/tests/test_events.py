import json
import sqlite3
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from app import ingestion, store
from app.main import app

INGEST = "/api/v1/events/ingest-sample"
EVENTS = "/api/v1/events"
ALERTS = "/api/v1/alerts"


@pytest.fixture(autouse=True)
def isolated_db(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "DATABASE", tmp_path / "test.sqlite3")


@pytest.fixture
def client():
    with TestClient(app) as session:
        yield session


@pytest.fixture
def sample(tmp_path, monkeypatch):
    path = tmp_path / "test.jsonl"
    monkeypatch.setattr(ingestion, "SAMPLE", path)

    def write(records):
        path.write_text("".join(json.dumps(row) + "\n" for row in records))
    return write


def failure(number, seconds=0):
    start = datetime(2026, 1, 1, tzinfo=UTC)
    return {
        "event_id": f"demo-{number:03}",
        "timestamp": (start + timedelta(seconds=seconds)).isoformat(),
        "windows_event_id": 4625,
        "account": "lab-echo",
        "source_ip": "192.0.2.10",
    }


def test_duplicate_json_keys_reject_entire_batch(client, sample):
    sample([failure(1)])
    with ingestion.SAMPLE.open("a") as out:
        out.write('{"account":"lab-ambiguous",' + json.dumps(failure(2))[1:] + "\n")
    response = client.post(INGEST)
    assert response.status_code == 422
    assert "lab-ambiguous" not in response.text
    assert client.get(EVENTS).json() == []


def test_sample_and_persistence(client):
    assert client.get(EVENTS).json() == []
    assert client.get(ALERTS).json() == []
    result = client.post(INGEST)
    assert result.status_code == 200
    assert result.json() == dict(processed=9, inserted=9, duplicates=0, alerts_created=1)
    response = client.get(EVENTS)
    assert response.status_code == 200
    events = response.json()
    assert len(events) == 9
    assert events[0]["source_file"] == "windows_auth_sample.jsonl"
    assert events[0]["source_line"] == 1
    assert events[0]["timestamp"] == "2026-01-01T10:00:00Z"

    response = client.get(ALERTS)
    assert response.status_code == 200
    alert, = response.json()
    assert alert["rule_id"] == "TG-AUTH-001"
    assert alert["name"] == "Repeated Failed Authentication"
    assert alert["first_seen"] == "2026-01-01T10:00:00Z"
    assert alert["last_seen"] == "2026-01-01T10:04:00Z"
    assert alert["event_ids"] == ["demo-001", "demo-004", "demo-006", "demo-007", "demo-008"]
    assert "5 failed logons" in alert["explanation"]
    detail = client.get(f"{ALERTS}/{alert['alert_id']}")
    assert detail.status_code == 200
    assert detail.json() == alert

    assert client.post(INGEST).json() == dict(
        processed=9, inserted=0, duplicates=9, alerts_created=0
    )
    assert client.get(ALERTS).json() == [alert]
    with store.connect() as db:
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []
        assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert db.execute("SELECT COUNT(*) FROM alert_event_evidence").fetchone()[0] == 5


@pytest.mark.parametrize("change", [
    {"windows_event_id": 4624}, {"source_ip": "198.51.100.1"}, {"account": "lab-other"},
])
def test_four_failures_plus_unrelated_event(client, sample, change):
    sample([failure(i) for i in range(4)] + [failure(5) | change])
    assert client.post(INGEST).json()["alerts_created"] == 0


@pytest.mark.parametrize(("seconds", "expected"), [(300, 1), (301, 0)])
def test_window_boundary_out_of_order(client, sample, seconds, expected):
    sample([failure(5, seconds)] + [failure(i) for i in range(4)])
    assert client.post(INGEST).json()["alerts_created"] == expected


def test_sliding_window(client, sample):
    sample([failure(i, i * 75) for i in range(6)])
    assert client.post(INGEST).json()["alerts_created"] == 1
    alert, = client.get(ALERTS).json()
    assert alert["event_ids"] == [f"demo-{i:03}" for i in range(6)]
    with store.connect() as db:
        assert db.execute("SELECT COUNT(*) FROM security_alerts").fetchone()[0] == 1


def test_episode_extension_and_replay(client, sample):
    sample([failure(i, 60 * i) for i in range(5)])
    assert client.post(INGEST).json()["alerts_created"] == 1
    original, = client.get(ALERTS).json()
    sample([failure(5, 540), failure(6, 840)])
    assert client.post(INGEST).json()["alerts_created"] == 0
    updated, = client.get(ALERTS).json()
    assert updated["alert_id"] == original["alert_id"]
    assert updated["first_seen"] == original["first_seen"]
    assert updated["last_seen"] == "2026-01-01T00:14:00Z"
    assert updated["event_ids"] == original["event_ids"] + ["demo-005", "demo-006"]
    assert client.post(INGEST).json() == dict(
        processed=2, inserted=0, duplicates=2, alerts_created=0
    )
    assert client.get(ALERTS).json() == [updated]
    assert len(client.get(EVENTS).json()) == 7


def test_long_chain_still_needs_a_qualifying_window(client, sample):
    sample([failure(i, i * 100) for i in range(7)])
    assert client.post(INGEST).json()["alerts_created"] == 0
    sample([failure(7, 601)])
    assert client.post(INGEST).json()["alerts_created"] == 0
    sample([failure(8, 602)])
    assert client.post(INGEST).json()["alerts_created"] == 1
    alert, = client.get(ALERTS).json()
    assert len(alert["event_ids"]) == 9


@pytest.mark.parametrize("change", [{"account": "lab-second"}, {"source_ip": "198.51.100.2"}])
def test_distinct_pairs_never_merge(client, sample, change):
    sample([failure(i) for i in range(5)] + [failure(i) | change for i in range(5, 10)])
    assert client.post(INGEST).json()["alerts_created"] == 2
    a, b = client.get(ALERTS).json()
    assert len(a["event_ids"]) == len(b["event_ids"]) == 5
    assert set(a["event_ids"]).isdisjoint(b["event_ids"])


def test_success_cannot_bridge_gap_but_late_failure_can(client, sample):
    sample([failure(i) for i in range(5)] +
           [failure(5, 150) | {"windows_event_id": 4624}] +
           [failure(i, 301) for i in range(6, 11)])
    assert client.post(INGEST).json()["alerts_created"] == 2
    later, earlier = client.get(ALERTS).json()
    assert len(later["event_ids"]) == len(earlier["event_ids"]) == 5
    sample([failure(11, 150)])
    assert client.post(INGEST).json()["alerts_created"] == 0
    merged, = client.get(ALERTS).json()
    assert merged["alert_id"] == earlier["alert_id"]
    assert merged["event_ids"] == earlier["event_ids"] + ["demo-011"] + later["event_ids"]
    assert client.get(f"{ALERTS}/{later['alert_id']}").json() == later
    assert len(client.get(EVENTS).json()) == 12
    assert client.post(INGEST).json()["alerts_created"] == 0
    assert client.get(ALERTS).json() == [merged]


def test_backfill_keeps_first_seen(client, sample):
    sample([failure(i, 60) for i in range(5)])
    client.post(INGEST)
    original, = client.get(ALERTS).json()
    sample([failure(5, 0)])
    assert client.post(INGEST).json()["alerts_created"] == 0
    updated, = client.get(ALERTS).json()
    assert updated["first_seen"] == original["first_seen"]
    assert updated["alert_id"] == original["alert_id"]
    assert updated["event_ids"][0] == "demo-005"


def test_database_constraints(client):
    client.post(INGEST)
    alert, = client.get(ALERTS).json()
    with store.connect() as db:
        assert db.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("INSERT INTO security_events SELECT * FROM security_events LIMIT 1")
        for pair in [(alert["alert_id"], "demo-001"), (alert["alert_id"], "absent"),
                     ("absent", "demo-001")]:
            with pytest.raises(sqlite3.IntegrityError):
                db.execute("INSERT INTO alert_event_evidence VALUES (?, ?)", pair)


def test_offsets_and_batch_duplicates(client, sample):
    sample([failure(1) | {"timestamp": "2026-01-01T05:30:00+05:30"}, failure(1)])
    assert client.post(INGEST).json()["duplicates"] == 1
    assert client.get(EVENTS).json()[0]["timestamp"] == "2026-01-01T00:00:00Z"


@pytest.mark.parametrize("bad", [
    {}, {"timestamp": "2026-01-01T10:00:00"}, {"timestamp": 1},
    {"windows_event_id": 9999}, {"windows_event_id": "4625"},
    {"windows_event_id": 4625.0}, {"source_ip": "127.0.0.1"},
    {"source_ip": 123}, {"account": "private-value"}, {"unexpected": "private-value"},
    {"event_id": "demo-001", "account": "lab-conflict"},
])
def test_invalid_batch_rolls_back(client, sample, bad):
    sample([failure(1), failure(2) | bad if bad else {}])
    result = client.post(INGEST)
    assert result.status_code == 422
    assert result.json()["detail"]["line"] == 2
    assert "private-value" not in result.text
    assert client.get(EVENTS).json() == []


def test_malformed_json():
    with pytest.raises(ingestion.InvalidSample) as exc:
        ingestion.parse_record(b"{broken", 7)
    assert exc.value.line == 7
    assert "broken" not in str(exc.value)


def test_reject_external_input(client):
    assert client.post(INGEST, json={"path": "unapproved"}).status_code == 422
    assert client.post(INGEST, params={"file": "unapproved"}).status_code == 422
    assert client.get(EVENTS).json() == []
    assert client.get(ALERTS + "/invalid").status_code == 422
    assert client.get(ALERTS + "/" + "0" * 64).status_code == 404


def test_missing_sample(client, tmp_path, monkeypatch):
    monkeypatch.setattr(ingestion, "SAMPLE", tmp_path / "absent.jsonl")
    response = client.post(INGEST)
    assert response.status_code == 503
    assert "absent.jsonl" not in response.text


def test_local_access(client):
    assert client.post(INGEST, headers={"Origin": "https://example.invalid"}).status_code == 403
    with TestClient(app, client=("192.0.2.9", 5000), base_url="http://127.0.0.1") as remote:
        assert remote.get(EVENTS).status_code == 403
    with TestClient(app, client=("127.0.0.1", 5000), base_url="http://127.0.0.1") as local:
        assert local.get(EVENTS).json() == []


def test_detection_failure_rolls_back_events(client, monkeypatch):
    def fail(db):
        raise OSError("fictional failure")

    monkeypatch.setattr(ingestion, "detect", fail)
    assert client.post(INGEST).status_code == 503
    assert client.get(EVENTS).json() == []
