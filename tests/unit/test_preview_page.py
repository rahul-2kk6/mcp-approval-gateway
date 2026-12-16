from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.approvals.service import (
    RequestNotFoundError,
    get_request_preview,
    submit_request,
)
from app.auth.sessions import SESSION_COOKIE_NAME, create_session_cookie_value
from app.auth.tokens import generate_token, hash_token
from app.config import settings
from app.db.base import Base
from app.db.models import User
from app.db.session import get_db
from app.main import create_app
from app.policy.engine import PolicyResult


def _setup_app(tmp_path: Path, monkeypatch):
    engine = create_engine(
        f"sqlite+pysqlite:///{tmp_path / 'preview.db'}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(engine)
    session_local = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

    monkeypatch.setattr(settings, "session_secret", "test-session-secret-key")
    application = create_app(token_verifier=lambda _tok: None)

    def override_get_db():
        with session_local() as db:
            yield db

    application.dependency_overrides[get_db] = override_get_db
    return TestClient(application), session_local, engine


def test_preview_page_shows_all_arguments_and_escapes_xss(tmp_path: Path, monkeypatch):
    client, session_local, engine = _setup_app(tmp_path, monkeypatch)
    now = datetime.now(UTC)

    with session_local() as db:
        owner = User(id=uuid4(), github_id="hasini")
        db.add(owner)
        db.commit()

        submitted = submit_request(
            owner.id,
            "github_create_issue",
            {
                "repo": "Hasini101106/gateway-sandbox",
                "title": 'Fix <script>alert("xss")</script>',
                "body": '<img src=x onerror=alert(2)> & "><svg onload=alert(3)>',
                "extra_nested": {"flag": True, "count": 7},
            },
            PolicyResult(decision="ask", reason="ask", policy_version=3, expires_minutes=15),
            db=db,
            now=now,
        )

    client.cookies.set(SESSION_COOKIE_NAME, create_session_cookie_value(owner))
    resp = client.get(f"/approvals/{submitted.request_id}")
    assert resp.status_code == 200
    assert "github_create_issue" in resp.text
    assert str(submitted.request_id) in resp.text
    assert "Hasini101106/gateway-sandbox" in resp.text
    assert "extra_nested" in resp.text
    assert "policy v3" in resp.text

    # All untrusted HTML payloads must be escaped, never rendered as active tags.
    assert "<script>" not in resp.text
    assert "<img " not in resp.text
    assert "<svg " not in resp.text
    assert "&lt;script&gt;alert" in resp.text
    assert "&lt;img src=x onerror=alert(2)&gt;" in resp.text
    assert "&lt;svg onload=alert(3)&gt;" in resp.text
    engine.dispose()


def test_preview_page_hides_other_users_requests_and_missing_ids(tmp_path: Path, monkeypatch):
    client, session_local, engine = _setup_app(tmp_path, monkeypatch)

    with session_local() as db:
        alice = User(id=uuid4(), github_id="alice")
        bob = User(id=uuid4(), github_id="bob")
        db.add_all([alice, bob])
        db.commit()

        alice_req = submit_request(
            alice.id,
            "db_execute",
            {"sql": "UPDATE items SET qty = 1 WHERE id = 42"},
            PolicyResult(decision="ask", reason="ask", expires_minutes=10),
            db=db,
        )

    client.cookies.set(SESSION_COOKIE_NAME, create_session_cookie_value(bob))
    other_resp = client.get(f"/approvals/{alice_req.request_id}")
    assert other_resp.status_code == 404

    missing_resp = client.get(f"/approvals/{uuid4()}")
    assert missing_resp.status_code == 404

    invalid_uuid_resp = client.get("/approvals/not-a-uuid")
    assert invalid_uuid_resp.status_code == 422
    engine.dispose()


def test_preview_page_requires_human_session_and_rejects_agent_tokens(tmp_path: Path, monkeypatch):
    client, session_local, engine = _setup_app(tmp_path, monkeypatch)
    raw_token = generate_token()

    with session_local() as db:
        owner = User(id=uuid4(), github_id="owner", agent_token_hash=hash_token(raw_token))
        db.add(owner)
        db.commit()

        req = submit_request(
            owner.id,
            "github_close_issue",
            {"repo": "Hasini101106/gateway-sandbox", "number": 5},
            PolicyResult(decision="ask", reason="ask", expires_minutes=15),
            db=db,
        )

    unauth = client.get(f"/approvals/{req.request_id}", follow_redirects=False)
    assert unauth.status_code == 303
    assert unauth.headers["location"] == "/"

    bearer = client.get(
        f"/approvals/{req.request_id}",
        headers={"Authorization": f"Bearer {raw_token}"},
        follow_redirects=False,
    )
    assert bearer.status_code == 401
    engine.dispose()


def test_get_request_preview_marks_expired_pending_request(tmp_path: Path, monkeypatch):
    _, session_local, engine = _setup_app(tmp_path, monkeypatch)
    start = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)

    with session_local() as db:
        owner = User(id=uuid4(), github_id="owner")
        intruder = User(id=uuid4(), github_id="intruder")
        db.add_all([owner, intruder])
        db.commit()

        req = submit_request(
            owner.id,
            "github_add_comment",
            {"repo": "Hasini101106/gateway-sandbox", "number": 2, "body": "hello"},
            PolicyResult(decision="ask", reason="ask", expires_minutes=15),
            db=db,
            now=start,
        )

        with pytest.raises(RequestNotFoundError):
            get_request_preview(intruder.id, req.request_id, db=db, now=start)

        preview = get_request_preview(owner.id, req.request_id, db=db, now=start + timedelta(minutes=20))
        assert preview.state == "expired"
        assert preview.args_items == [
            ("body", "hello"),
            ("number", "2"),
            ("repo", "Hasini101106/gateway-sandbox"),
        ]
    engine.dispose()
