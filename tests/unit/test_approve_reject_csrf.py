import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.approvals.service import submit_request
from app.auth.sessions import SESSION_COOKIE_NAME, create_session_cookie_value
from app.auth.tokens import generate_token, hash_token
from app.config import settings
from app.db.base import Base
from app.db.models import Approval, ToolRequest, User
from app.db.session import get_db
from app.main import create_app
from app.policy.engine import PolicyResult


def _setup_app(tmp_path: Path, monkeypatch):
    engine = create_engine(
        f"sqlite+pysqlite:///{tmp_path / 'decisions.db'}",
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


def _extract_csrf(html: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert match is not None, "csrf_token hidden input missing from HTML"
    return match.group(1)


def test_human_owner_can_approve_with_valid_csrf_and_double_click_is_refused(tmp_path: Path, monkeypatch):
    client, session_local, engine = _setup_app(tmp_path, monkeypatch)

    with session_local() as db:
        owner = User(id=uuid4(), github_id="hasini")
        db.add(owner)
        db.commit()

        submitted = submit_request(
            owner.id,
            "github_create_issue",
            {"repo": "Hasini101106/gateway-sandbox", "title": "Fix bug", "body": "Details"},
            PolicyResult(decision="ask", reason="ask", expires_minutes=15),
            db=db,
        )

    client.cookies.set(SESSION_COOKIE_NAME, create_session_cookie_value(owner))
    preview_resp = client.get(f"/approvals/{submitted.request_id}")
    assert preview_resp.status_code == 200
    assert f"/approvals/{submitted.request_id}/approve" in preview_resp.text
    assert f"/approvals/{submitted.request_id}/reject" in preview_resp.text
    csrf_token = _extract_csrf(preview_resp.text)

    approve_resp = client.post(
        f"/approvals/{submitted.request_id}/approve",
        data={"csrf_token": csrf_token},
        follow_redirects=False,
    )
    assert approve_resp.status_code == 303
    assert approve_resp.headers["location"] == f"/approvals/{submitted.request_id}"

    after_resp = client.get(f"/approvals/{submitted.request_id}")
    assert after_resp.status_code == 200
    assert "approved" in after_resp.text
    assert f"/approvals/{submitted.request_id}/approve" not in after_resp.text

    second_click = client.post(
        f"/approvals/{submitted.request_id}/approve",
        data={"csrf_token": csrf_token},
        follow_redirects=False,
    )
    assert second_click.status_code == 409

    reject_after = client.post(
        f"/approvals/{submitted.request_id}/reject",
        data={"csrf_token": csrf_token},
        follow_redirects=False,
    )
    assert reject_after.status_code == 409

    with session_local() as db:
        req = db.get(ToolRequest, submitted.request_id)
        approvals = db.scalars(select(Approval).where(Approval.request_id == submitted.request_id)).all()
        assert req is not None
        assert req.state == "approved"
        assert len(approvals) == 1
        assert approvals[0].approver_id == owner.id
        assert approvals[0].decision == "approved"
        assert approvals[0].args_hash == req.args_hash
    engine.dispose()


def test_human_owner_can_reject_with_valid_csrf(tmp_path: Path, monkeypatch):
    client, session_local, engine = _setup_app(tmp_path, monkeypatch)

    with session_local() as db:
        owner = User(id=uuid4(), github_id="hasini")
        db.add(owner)
        db.commit()

        submitted = submit_request(
            owner.id,
            "github_close_issue",
            {"repo": "Hasini101106/gateway-sandbox", "number": 4},
            PolicyResult(decision="ask", reason="ask", expires_minutes=15),
            db=db,
        )

    client.cookies.set(SESSION_COOKIE_NAME, create_session_cookie_value(owner))
    csrf_token = _extract_csrf(client.get(f"/approvals/{submitted.request_id}").text)

    reject_resp = client.post(
        f"/approvals/{submitted.request_id}/reject",
        data={"csrf_token": csrf_token},
        follow_redirects=False,
    )
    assert reject_resp.status_code == 303

    with session_local() as db:
        req = db.get(ToolRequest, submitted.request_id)
        approval = db.scalar(select(Approval).where(Approval.request_id == submitted.request_id))
        assert req is not None
        assert req.state == "rejected"
        assert approval is not None
        assert approval.decision == "rejected"
    engine.dispose()


def test_agent_token_cannot_approve_or_reject(tmp_path: Path, monkeypatch):
    client, session_local, engine = _setup_app(tmp_path, monkeypatch)
    raw_token = generate_token()

    with session_local() as db:
        owner = User(id=uuid4(), github_id="hasini", agent_token_hash=hash_token(raw_token))
        db.add(owner)
        db.commit()

        submitted = submit_request(
            owner.id,
            "github_create_issue",
            {"repo": "Hasini101106/gateway-sandbox", "title": "Self approve attempt"},
            PolicyResult(decision="ask", reason="ask", expires_minutes=15),
            db=db,
        )

    for action in ("approve", "reject"):
        resp = client.post(
            f"/approvals/{submitted.request_id}/{action}",
            headers={"Authorization": f"Bearer {raw_token}"},
            data={"csrf_token": "anything"},
            follow_redirects=False,
        )
        assert resp.status_code == 401

    with session_local() as db:
        req = db.get(ToolRequest, submitted.request_id)
        assert req is not None
        assert req.state == "pending"
        assert db.scalar(select(Approval).where(Approval.request_id == submitted.request_id)) is None
    engine.dispose()


def test_missing_or_forged_csrf_token_is_rejected(tmp_path: Path, monkeypatch):
    client, session_local, engine = _setup_app(tmp_path, monkeypatch)

    with session_local() as db:
        owner = User(id=uuid4(), github_id="hasini")
        db.add(owner)
        db.commit()

        submitted = submit_request(
            owner.id,
            "db_execute",
            {"sql": "UPDATE items SET qty = 2 WHERE id = 1"},
            PolicyResult(decision="ask", reason="ask", expires_minutes=10),
            db=db,
        )

    client.cookies.set(SESSION_COOKIE_NAME, create_session_cookie_value(owner, csrf_token="real-csrf"))

    missing_csrf = client.post(f"/approvals/{submitted.request_id}/approve", follow_redirects=False)
    assert missing_csrf.status_code == 403

    bad_csrf = client.post(
        f"/approvals/{submitted.request_id}/reject",
        data={"csrf_token": "forged-csrf"},
        follow_redirects=False,
    )
    assert bad_csrf.status_code == 403

    with session_local() as db:
        req = db.get(ToolRequest, submitted.request_id)
        assert req is not None
        assert req.state == "pending"
        assert db.scalar(select(Approval).where(Approval.request_id == submitted.request_id)) is None
    engine.dispose()


def test_other_user_cannot_approve_and_expired_request_is_refused(tmp_path: Path, monkeypatch):
    client, session_local, engine = _setup_app(tmp_path, monkeypatch)
    now = datetime.now(UTC)

    with session_local() as db:
        alice = User(id=uuid4(), github_id="alice")
        bob = User(id=uuid4(), github_id="bob")
        db.add_all([alice, bob])
        db.commit()

        alice_req = submit_request(
            alice.id,
            "github_create_issue",
            {"repo": "Hasini101106/gateway-sandbox", "title": "Alice issue"},
            PolicyResult(decision="ask", reason="ask", expires_minutes=15),
            db=db,
            now=now,
        )
        expired_req = submit_request(
            alice.id,
            "github_add_comment",
            {"repo": "Hasini101106/gateway-sandbox", "number": 1, "body": "old"},
            PolicyResult(decision="ask", reason="ask", expires_minutes=5),
            db=db,
            now=now - timedelta(minutes=10),
        )

    client.cookies.set(SESSION_COOKIE_NAME, create_session_cookie_value(bob, csrf_token="bob-csrf"))
    cross_user = client.post(
        f"/approvals/{alice_req.request_id}/approve",
        data={"csrf_token": "bob-csrf"},
        follow_redirects=False,
    )
    assert cross_user.status_code == 404

    client.cookies.set(SESSION_COOKIE_NAME, create_session_cookie_value(alice, csrf_token="alice-csrf"))
    expired_resp = client.post(
        f"/approvals/{expired_req.request_id}/approve",
        data={"csrf_token": "alice-csrf"},
        follow_redirects=False,
    )
    assert expired_resp.status_code == 409

    with session_local() as db:
        assert db.get(ToolRequest, alice_req.request_id).state == "pending"
        assert db.get(ToolRequest, expired_req.request_id).state == "expired"
    engine.dispose()
