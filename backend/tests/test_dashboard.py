"""Test the in-process proxy with an isolated synthetic evidence store."""
import pytest
from fastapi.testclient import TestClient

from app import store
from app.dashboard import dashboard

URL = "http://127.0.0.1:8765"
WRITE = {"x-traceguard": "dashboard", "origin": URL}
SAMPLE = "/api/v1/events/ingest-sample"


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "DATABASE", tmp_path / "dashboard.sqlite3")
    monkeypatch.setenv("TRACEGUARD_OLLAMA_ENABLED", "false")
    with TestClient(dashboard, base_url=URL, client=("127.0.0.1", 1234)) as c:
        yield c


def test_dashboard_api(client):
    health = client.get("/health")
    assert health.json()["status"] == "ok"
    assert "frame-ancestors 'none'" in health.headers["content-security-policy"]
    assert client.get("/api/v1/events").json() == []
    assert client.post(SAMPLE, headers=WRITE).json()["inserted"] == 9
    alert, = client.get("/api/v1/alerts").json()
    path = "/api/v1/alerts/" + alert["alert_id"]
    assert client.get(path + "/investigations").json() == []
    assert client.post(path + "/investigate", headers=WRITE).status_code == 503
    assert client.post("/api/v1/investigations/1/review", headers=WRITE,
                       json={"status": "pending"}).status_code == 404


@pytest.mark.parametrize("path", [
    "/docs", "/openapi.json", "/api/v1/events?redirect=other", "/api/v1/other",
    "/api/v1/alerts/bad/investigations", "/assets/subdir/file", "/.env", "/api/chat",
])
def test_proxy_denies_unknown_routes(client, path):
    assert client.get(path).status_code == 403


def test_proxy_blocks_foreign_requests(client):
    for headers in [{}, {**WRITE, "origin": "https://example.invalid"},
                    {**WRITE, "sec-fetch-site": "cross-site"}, {**WRITE, "host": "other.test"}]:
        assert client.post(SAMPLE, headers=headers).status_code == 403
    assert client.post(SAMPLE, headers=WRITE, content="x" * 129).status_code == 403
    assert client.get(SAMPLE).status_code == 403
    assert client.get("/api/v1/events").json() == []
    with TestClient(dashboard, base_url=URL, client=("192.0.2.7", 1234)) as external:
        assert external.get("/health").status_code == 403
