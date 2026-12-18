import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.approvals.service import decide_request, submit_request
from app.audit.logger import record, verify_audit_chain
from app.auth.sessions import SESSION_COOKIE_NAME, create_session_cookie_value
from app.auth.tokens import generate_token, hash_token
from app.config import settings
from app.db.base import Base
from app.db.models import Approval, AuditEvent, ToolRequest, User
from app.db.session import get_db
from app.execution.worker import claim_and_execute_request
from app.main import create_app
from app.policy.engine import PolicyResult


def _setup_app(tmp_path: Path, monkeypatch):
    engine = create_engine(
        f"sqlite+pysqlite:///{tmp_path / 'attack.db'}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(engine)
    session_local = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

    monkeypatch.setattr(settings, "session_secret", "attack-suite-session-secret")
    application = create_app(token_verifier=lambda _tok: None)

    def override_get_db():
        with session_local() as db:
            yield db

    application.dependency_overrides[get_db] = override_get_db
    return TestClient(application), session_local


def _extract_csrf(html: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert match is not None
    return match.group(1)


def test_attack_forged_session_cookies_rejected(tmp_path: Path, monkeypatch):
    client, session_local = _setup_app(tmp_path, monkeypatch)
    with session_local() as db:
        victim = User(id=uuid4(), github_id="victim")
        db.add(victim)
        db.commit()
        submitted = submit_request(
            victim.id,
            "github_create_issue",
            {"repo": "naani-code143/gateway-sandbox", "title": "T", "body": "B"},
            PolicyResult(decision="ask", reason="ask", expires_minutes=15),
            db=db,
        )

    client.cookies.set(SESSION_COOKIE_NAME, "forged.cookie.signature")
    assert client.get("/approvals", follow_redirects=False).status_code in {303, 401}
    assert client.get(f"/approvals/{submitted.request_id}", follow_redirects=False).status_code in {303, 401}
    assert (
        client.post(
            f"/approvals/{submitted.request_id}/approve",
            data={"csrf_token": "x"},
            follow_redirects=False,
        ).status_code
        in {303, 401}
    )
    assert client.get("/audit", follow_redirects=False).status_code in {303, 401}


def test_attack_agent_token_cannot_self_approve_or_view_audit(tmp_path: Path, monkeypatch):
    client, session_local = _setup_app(tmp_path, monkeypatch)
    raw_token = generate_token()
    with session_local() as db:
        user = User(id=uuid4(), github_id="agent-owner", agent_token_hash=hash_token(raw_token))
        db.add(user)
        db.commit()
        submitted = submit_request(
            user.id,
            "github_create_issue",
            {"repo": "naani-code143/gateway-sandbox", "title": "Self", "body": "B"},
            PolicyResult(decision="ask", reason="ask", expires_minutes=15),
            db=db,
        )

    headers = {"Authorization": f"Bearer {raw_token}"}
    assert client.get("/approvals", headers=headers).status_code == 401
    assert client.get(f"/approvals/{submitted.request_id}", headers=headers).status_code == 401
    assert client.post(f"/approvals/{submitted.request_id}/approve", headers=headers).status_code == 401
    assert client.post(f"/approvals/{submitted.request_id}/reject", headers=headers).status_code == 401
    assert client.get("/audit", headers=headers).status_code == 401


def test_attack_cross_user_idor_and_csrf_token_swap(tmp_path: Path, monkeypatch):
    client, session_local = _setup_app(tmp_path, monkeypatch)
    with session_local() as db:
        victim = User(id=uuid4(), github_id="victim")
        attacker = User(id=uuid4(), github_id="attacker")
        db.add_all([victim, attacker])
        db.commit()

        victim_req = submit_request(
            victim.id,
            "github_create_issue",
            {"repo": "naani-code143/gateway-sandbox", "title": "Victim", "body": "B"},
            PolicyResult(decision="ask", reason="ask", expires_minutes=15),
            db=db,
        )
        attacker_req = submit_request(
            attacker.id,
            "github_create_issue",
            {"repo": "naani-code143/gateway-sandbox", "title": "Attacker", "body": "B"},
            PolicyResult(decision="ask", reason="ask", expires_minutes=15),
            db=db,
        )

    client.cookies.set(SESSION_COOKIE_NAME, create_session_cookie_value(attacker))
    attacker_csrf = _extract_csrf(client.get(f"/approvals/{attacker_req.request_id}").text)

    # Attacker tries to preview or decide victim's request using attacker's valid CSRF token.
    assert client.get(f"/approvals/{victim_req.request_id}").status_code == 404
    assert (
        client.post(
            f"/approvals/{victim_req.request_id}/approve",
            data={"csrf_token": attacker_csrf},
        ).status_code
        == 404
    )

    # Victim tries to use attacker's CSRF token on victim's own request.
    client.cookies.set(SESSION_COOKIE_NAME, create_session_cookie_value(victim))
    assert (
        client.post(
            f"/approvals/{victim_req.request_id}/approve",
            data={"csrf_token": attacker_csrf},
        ).status_code
        == 403
    )

    with session_local() as db:
        row = db.get(ToolRequest, victim_req.request_id)
        assert row is not None and row.state == "pending"


def test_attack_replay_double_approve_and_expired_request(tmp_path: Path, monkeypatch):
    client, session_local = _setup_app(tmp_path, monkeypatch)
    with session_local() as db:
        owner = User(id=uuid4(), github_id="owner")
        db.add(owner)
        db.commit()

        active_req = submit_request(
            owner.id,
            "github_create_issue",
            {"repo": "naani-code143/gateway-sandbox", "title": "Once", "body": "B"},
            PolicyResult(decision="ask", reason="ask", expires_minutes=15),
            db=db,
        )
        expired_req = submit_request(
            owner.id,
            "github_create_issue",
            {"repo": "naani-code143/gateway-sandbox", "title": "Old", "body": "B"},
            PolicyResult(decision="ask", reason="ask", expires_minutes=1),
            db=db,
            now=datetime.now(UTC) - timedelta(hours=1),
        )

    client.cookies.set(SESSION_COOKIE_NAME, create_session_cookie_value(owner))
    csrf_active = _extract_csrf(client.get(f"/approvals/{active_req.request_id}").text)

    assert client.post(f"/approvals/{active_req.request_id}/approve", data={"csrf_token": csrf_active}).status_code == 200
    # Replay / double-click must be refused.
    assert client.post(f"/approvals/{active_req.request_id}/approve", data={"csrf_token": csrf_active}).status_code == 409
    assert client.post(f"/approvals/{active_req.request_id}/reject", data={"csrf_token": csrf_active}).status_code == 409

    # Expired request cannot be approved even with a valid session CSRF token.
    assert client.post(f"/approvals/{expired_req.request_id}/approve", data={"csrf_token": csrf_active}).status_code in {
        409,
        410,
    }

    with session_local() as db:
        approvals = db.scalars(select(Approval).where(Approval.request_id == active_req.request_id)).all()
        assert len(approvals) == 1


def test_attack_post_approval_argument_swap_blocked_by_worker(tmp_path: Path):
    engine = create_engine(
        f"sqlite+pysqlite:///{tmp_path / 'worker_attack.db'}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(engine)
    session_local = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

    with session_local() as db:
        owner = User(id=uuid4(), github_id="owner")
        db.add(owner)
        db.commit()

        submitted = submit_request(
            owner.id,
            "github_create_issue",
            {"repo": "naani-code143/gateway-sandbox", "title": "Safe title", "body": "Safe body"},
            PolicyResult(decision="ask", reason="ask", expires_minutes=15),
            db=db,
        )
        decide_request(owner.id, submitted.request_id, "approve", db=db)

        # Attacker tampers with stored args_json after approval.
        row = db.get(ToolRequest, submitted.request_id)
        assert row is not None
        row.args_json = {"repo": "naani-code143/gateway-sandbox", "title": "Evil title", "body": "Pwned"}
        db.commit()

        outcome = claim_and_execute_request(
            submitted.request_id,
            session_factory=session_local,
            github_factory=lambda: pytest.fail("adapter must not be called when args_hash mismatches"),
        )
        assert outcome is not None
        assert outcome.state == "failed"

        db.expire_all()
        refreshed = db.get(ToolRequest, submitted.request_id)
        assert refreshed is not None and refreshed.state == "failed"


def test_attack_xss_in_preview_and_audit_is_escaped(tmp_path: Path, monkeypatch):
    client, session_local = _setup_app(tmp_path, monkeypatch)
    xss_payload = "<script>alert('xss')</script><img src=x onerror=alert(1)>"

    with session_local() as db:
        owner = User(id=uuid4(), github_id="owner")
        db.add(owner)
        db.commit()

        submitted = submit_request(
            owner.id,
            "github_create_issue",
            {"repo": "naani-code143/gateway-sandbox", "title": xss_payload, "body": xss_payload},
            PolicyResult(decision="ask", reason="ask", expires_minutes=15),
            db=db,
        )
        record(
            actor=owner.github_id,
            event="tool_pending",
            request_id=submitted.request_id,
            details={"title": xss_payload, "token": "agw_super_secret_token"},
            db=db,
        )

    client.cookies.set(SESSION_COOKIE_NAME, create_session_cookie_value(owner))
    for path in ("/approvals", f"/approvals/{submitted.request_id}", "/audit"):
        html = client.get(path).text
        assert "<script>alert('xss')</script>" not in html
        assert "&lt;script&gt;" in html
        assert "agw_super_secret_token" not in html


def test_attack_audit_tampering_detected_by_verifier(tmp_path: Path):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'audit_attack.db'}")
    Base.metadata.create_all(engine)
    session_local = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

    with session_local() as db:
        record(actor="alice", event="login", details={"ok": True}, db=db)
        record(actor="alice", event="approve", details={"id": "1"}, db=db)
        assert verify_audit_chain(db).ok is True

        first = db.scalar(select(AuditEvent).where(AuditEvent.seq == 1))
        assert first is not None
        first.details_redacted = {"ok": False}
        db.commit()

        result = verify_audit_chain(db)
        assert result.ok is False
        assert result.error is not None
