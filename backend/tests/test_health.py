from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_health_response():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {
        "status": "ok", "service": "traceguard-ai-api", "version": "0.1.0"
    }


def test_root_response():
    response = client.get("/")
    assert response.status_code == 200
    assert response.json() == {"name": "TraceGuard AI API", "version": "0.1.0"}


def test_application_metadata():
    assert app.title == "TraceGuard AI API"
    assert app.version == "0.1.0"
