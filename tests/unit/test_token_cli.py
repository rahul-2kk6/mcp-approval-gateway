import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app import cli
from app.auth import tokens
from app.db.base import Base
from app.main import create_app


def _setup_sqlite(monkeypatch, tmp_path):
    engine = create_engine(
        f"sqlite+pysqlite:///{tmp_path / 'tokens.db'}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(engine)
    test_session_local = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )
    monkeypatch.setattr(tokens, "SessionLocal", test_session_local)
    return test_session_local


def test_create_and_revoke_token_cli_flow(monkeypatch, capsys, tmp_path):
    _setup_sqlite(monkeypatch, tmp_path)

    assert cli.main(["create-token", "--user", "alice"]) == 0
    out = capsys.readouterr().out
    raw_token = out.strip().split(": ")[-1]
    assert raw_token.startswith("agw_")

    app = create_app()
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        ok_resp = client.post(
            "/mcp",
            headers={
                "Authorization": f"Bearer {raw_token}",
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
        assert ok_resp.status_code == 200

        assert cli.main(["revoke-token", "--user", "alice"]) == 0
        revoked_resp = client.post(
            "/mcp",
            headers={"Authorization": f"Bearer {raw_token}"},
            json={"jsonrpc": "2.0", "id": 2, "method": "initialize"},
        )
        assert revoked_resp.status_code == 401


def test_rotating_token_invalidates_previous_token(monkeypatch, tmp_path):
    _setup_sqlite(monkeypatch, tmp_path)

    first = tokens.create_agent_token("bob")
    second = tokens.create_agent_token("bob")

    assert first != second
    assert tokens.verify_token_in_db(first) is None
    user = tokens.verify_token_in_db(second)
    assert user is not None
    assert user.github_id == "bob"


def test_revoke_unknown_user_returns_nonzero(monkeypatch, capsys, tmp_path):
    _setup_sqlite(monkeypatch, tmp_path)
    assert cli.main(["revoke-token", "--user", "missing-user"]) == 1
    assert "not found" in capsys.readouterr().err

    with pytest.raises(ValueError, match="non-empty"):
        tokens.create_agent_token("   ")
