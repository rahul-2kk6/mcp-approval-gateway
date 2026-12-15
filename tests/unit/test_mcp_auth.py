from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError

from app.auth.tokens import extract_bearer_token, generate_token, hash_token
from app.db.models import User
from app.main import create_app


def test_extract_bearer_token():
    assert extract_bearer_token("Bearer secret-123") == "secret-123"
    assert extract_bearer_token("bearer secret-123") == "secret-123"
    assert extract_bearer_token(None) is None
    assert extract_bearer_token("Basic abc==") is None
    assert extract_bearer_token("Bearer   ") is None


def test_generate_and_hash_token():
    t1 = generate_token()
    t2 = generate_token()
    assert t1.startswith("agw_")
    assert t1 != t2
    assert len(hash_token(t1)) == 64
    assert hash_token(t1) == hash_token(t1)


def test_mcp_rejects_missing_and_malformed_tokens():
    app = create_app(token_verifier=lambda _tok: None)
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        assert client.post("/mcp", json={}).status_code == 401
        assert client.post("/mcp", headers={"Authorization": "Basic abc"}, json={}).status_code == 401


def test_mcp_rejects_bad_token():
    app = create_app(token_verifier=lambda _tok: None)
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        resp = client.post(
            "/mcp",
            headers={"Authorization": "Bearer wrong-token"},
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
        )
        assert resp.status_code == 401
        assert resp.headers["www-authenticate"] == "Bearer"


def test_mcp_fails_closed_when_db_unavailable():
    def broken_verifier(_tok: str) -> User | None:
        raise OperationalError("SELECT 1", {}, Exception("db down"))

    app = create_app(token_verifier=broken_verifier)
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        resp = client.post(
            "/mcp",
            headers={"Authorization": "Bearer any-token"},
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
        )
        assert resp.status_code == 503


def test_mcp_allows_valid_token_and_healthz_stays_open():
    valid_user = User(id=uuid4(), github_id="octocat", agent_token_hash=hash_token("good-token"))
    app = create_app(
        token_verifier=lambda tok: valid_user if tok == "good-token" else None,
    )
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        assert client.get("/healthz").status_code == 200
        resp = client.post(
            "/mcp",
            headers={
                "Authorization": "Bearer good-token",
                "Accept": "application/json, text/event-stream",
            },
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest", "version": "1.0"},
                },
            },
        )
        assert resp.status_code == 200
