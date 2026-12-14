from fastapi.testclient import TestClient

from app.main import app


def test_health():
    assert TestClient(app).get("/healthz").status_code == 200
