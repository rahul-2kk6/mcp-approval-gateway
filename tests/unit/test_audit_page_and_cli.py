from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import app.cli as cli_module
from app.approvals.service import decide_request, submit_request
from app.audit.logger import append_audit_event
from app.auth.sessions import SESSION_COOKIE_NAME, create_session_cookie_value
from app.auth.tokens import generate_token, hash_token
from app.config import settings
from app.db.base import Base
from app.db.models import AuditEvent, User
from app.db.session import get_db
from app.execution.worker import run_once
from app.main import create_app
from app.policy.engine import PolicyResult


def _setup_app(tmp_path: Path, monkeypatch):
    engine = create_engine(
        f"sqlite+pysqlite:///{tmp_path / 'audit_web.db'}",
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


def test_audit_page_requires_human_session_and_rejects_agent_tokens(tmp_path: Path, monkeypatch):
    client, session_local, engine = _setup_app(tmp_path, monkeypatch)
    raw_token = generate_token()

    with session_local() as db:
        db.add(User(id=uuid4(), github_id="alice", agent_token_hash=hash_token(raw_token)))
        db.commit()

    unauth = client.get("/audit", follow_redirects=False)
    assert unauth.status_code == 303
    assert unauth.headers["location"] == "/"

    bearer = client.get(
        "/audit",
        headers={"Authorization": f"Bearer {raw_token}"},
        follow_redirects=False,
    )
    assert bearer.status_code == 401
    engine.dispose()


def test_audit_page_shows_own_events_only_supports_search_and_escapes_html(tmp_path: Path, monkeypatch):
    client, session_local, engine = _setup_app(tmp_path, monkeypatch)

    class FakeGH:
        def create_issue(self, repo: str, title: str, body: str = "", request_marker=None):
            return {"number": 12, "url": f"https://github.com/{repo}/issues/12"}

    with session_local() as db:
        alice = User(id=uuid4(), github_id="alice")
        bob = User(id=uuid4(), github_id="bob")
        db.add_all([alice, bob])
        db.commit()

        policy = PolicyResult(decision="ask", reason="ask", expires_minutes=15)
        alice_req = submit_request(
            alice.id,
            "github_create_issue",
            {"repo": "Hasini101106/gateway-sandbox", "title": "Alice issue", "body": "ok"},
            policy,
            db=db,
        )
        decide_request(alice.id, alice_req.request_id, "approve", db=db)

        bob_req = submit_request(
            bob.id,
            "github_create_issue",
            {"repo": "bob/private-repo", "title": "Bob secret issue", "body": "secret"},
            policy,
            db=db,
        )
        append_audit_event(
            db,
            actor="alice",
            event="tool_executed",
            details={"tool": "github_list_issues", "note": "<script>alert(9)</script>"},
        )
        append_audit_event(
            db,
            actor="anonymous",
            event="auth_failed",
            details={"reason": "bad_token_for_someone_else"},
        )

    assert run_once(
        session_factory=session_local,
        github_factory=lambda: FakeGH(),  # type: ignore[arg-type]
        policy_evaluator=lambda _t, _a: PolicyResult(decision="ask", reason="ask", policy_version=1),
    ) == 1

    client.cookies.set(SESSION_COOKIE_NAME, create_session_cookie_value(alice))
    resp = client.get("/audit")
    assert resp.status_code == 200
    assert str(alice_req.request_id) in resp.text
    assert "request_succeeded" in resp.text
    assert "request_approved" in resp.text
    assert "tool_executed" in resp.text
    assert "&lt;script&gt;alert(9)&lt;/script&gt;" in resp.text
    assert "<script>alert(9)</script>" not in resp.text

    # Bob's events and anonymous auth failures must be hidden from Alice.
    assert str(bob_req.request_id) not in resp.text
    assert "bad_token_for_someone_else" not in resp.text

    filtered = client.get("/audit", params={"q": "request_succeeded"})
    assert filtered.status_code == 200
    assert "request_succeeded" in filtered.text
    assert "github_list_issues" not in filtered.text
    engine.dispose()


def test_verify_audit_cli_passes_when_valid_and_detects_edited_event(tmp_path: Path, capsys):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'cli_verify.db'}")
    Base.metadata.create_all(engine)
    session_local = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    anchor_file = tmp_path / "audit.head"

    with session_local() as db:
        e1 = append_audit_event(
            db,
            actor="alice",
            event="request_pending",
            details={"tool": "db_execute"},
            anchor_path=anchor_file,
        )
        e2 = append_audit_event(
            db,
            actor="alice",
            event="request_approved",
            details={"tool": "db_execute"},
            anchor_path=anchor_file,
        )

    assert cli_module.main(["verify-audit"], session_factory=session_local) == 0
    ok_out = capsys.readouterr().out
    assert "OK: verified 2 audit event(s)" in ok_out
    assert e2.hash in ok_out

    assert (
        cli_module.main(
            ["verify-audit", "--anchor-file", str(anchor_file)],
            session_factory=session_local,
        )
        == 0
    )
    capsys.readouterr()

    # Tamper with event 1 in the database and confirm verify-audit detects it.
    with session_local() as db:
        row = db.get(AuditEvent, e1.seq)
        assert row is not None
        row.details_redacted = {"tool": "tampered_tool"}
        db.commit()

    assert cli_module.main(["verify-audit"], session_factory=session_local) == 1
    err_out = capsys.readouterr().err
    assert "FAILED:" in err_out
    assert f"seq={e1.seq}" in err_out

    assert (
        cli_module.main(
            ["verify-audit", "--anchor-file", str(tmp_path / "missing.head")],
            session_factory=session_local,
        )
        == 1
    )
    engine.dispose()
