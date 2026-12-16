from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import parse_qs, urlparse
from uuid import uuid4

import httpx
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.approvals.service import submit_request
from app.auth.oauth import get_oauth_http_client
from app.auth.sessions import SESSION_COOKIE_NAME, create_session_cookie_value
from app.auth.tokens import generate_token, hash_token
from app.config import settings
from app.db.base import Base
from app.db.models import User
from app.db.session import get_db
from app.main import create_app
from app.policy.engine import PolicyResult


def _make_test_client(tmp_path: Path, monkeypatch, *, oauth_transport=None):
    engine = create_engine(
        f"sqlite+pysqlite:///{tmp_path / 'web.db'}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(engine)
    session_local = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

    monkeypatch.setattr(settings, "session_secret", "test-session-secret-key")
    monkeypatch.setattr(settings, "github_oauth_client_id", "test-client-id")
    monkeypatch.setattr(settings, "github_oauth_client_secret", "test-client-secret")
    monkeypatch.setattr(settings, "base_url", "http://localhost:8000")

    application = create_app(token_verifier=lambda _tok: None)

    def override_get_db():
        with session_local() as db:
            yield db

    application.dependency_overrides[get_db] = override_get_db

    if oauth_transport is not None:
        application.dependency_overrides[get_oauth_http_client] = lambda: httpx.Client(
            transport=oauth_transport
        )

    return TestClient(application), session_local, engine


def test_github_oauth_signin_creates_user_and_sets_signed_session(tmp_path: Path, monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "github.com":
            return httpx.Response(200, json={"access_token": "gho_test_token"})
        if request.url.host == "api.github.com":
            assert request.headers["authorization"] == "Bearer gho_test_token"
            return httpx.Response(200, json={"login": "Hasini101106"})
        raise AssertionError(f"Unexpected request: {request.url}")

    client, session_local, engine = _make_test_client(
        tmp_path,
        monkeypatch,
        oauth_transport=httpx.MockTransport(handler),
    )

    home_resp = client.get("/")
    assert home_resp.status_code == 200
    assert "/auth/login" in home_resp.text

    login_resp = client.get("/auth/login", follow_redirects=False)
    assert login_resp.status_code == 302
    redirect_url = urlparse(login_resp.headers["location"])
    assert redirect_url.netloc == "github.com"
    assert redirect_url.path == "/login/oauth/authorize"
    query = parse_qs(redirect_url.query)
    assert query["client_id"] == ["test-client-id"]
    assert query["redirect_uri"] == ["http://localhost:8000/auth/callback"]
    oauth_state = query["state"][0]

    callback_resp = client.get(
        "/auth/callback",
        params={"code": "oauth-code-123", "state": oauth_state},
        follow_redirects=False,
    )
    assert callback_resp.status_code == 303
    assert callback_resp.headers["location"] == "/approvals"
    assert SESSION_COOKIE_NAME in callback_resp.cookies

    with session_local() as db:
        user = db.scalar(select(User).where(User.github_id == "Hasini101106"))
        assert user is not None

    approvals_resp = client.get("/approvals")
    assert approvals_resp.status_code == 200
    assert "Hasini101106" in approvals_resp.text

    logout_resp = client.post("/auth/logout", follow_redirects=False)
    assert logout_resp.status_code == 303
    assert logout_resp.headers["location"] == "/"

    after_logout = client.get("/approvals", follow_redirects=False)
    assert after_logout.status_code == 303
    assert after_logout.headers["location"] == "/"
    engine.dispose()


def test_oauth_callback_rejects_mismatched_state(tmp_path: Path, monkeypatch):
    client, _, engine = _make_test_client(tmp_path, monkeypatch)

    client.get("/auth/login", follow_redirects=False)
    bad_resp = client.get(
        "/auth/callback",
        params={"code": "oauth-code-123", "state": "wrong-state"},
        follow_redirects=False,
    )
    assert bad_resp.status_code == 400
    engine.dispose()


def test_approvals_requires_human_session_and_rejects_agent_tokens(tmp_path: Path, monkeypatch):
    client, session_local, engine = _make_test_client(tmp_path, monkeypatch)
    raw_token = generate_token()
    with session_local() as db:
        user = User(id=uuid4(), github_id="agent-owner", agent_token_hash=hash_token(raw_token))
        db.add(user)
        db.commit()

    unauth = client.get("/approvals", follow_redirects=False)
    assert unauth.status_code == 303
    assert unauth.headers["location"] == "/"

    bearer_attempt = client.get(
        "/approvals",
        headers={"Authorization": f"Bearer {raw_token}"},
        follow_redirects=False,
    )
    assert bearer_attempt.status_code == 401

    client.cookies.set(SESSION_COOKIE_NAME, "tampered.cookie.value")
    tampered = client.get("/approvals", follow_redirects=False)
    assert tampered.status_code == 303
    assert tampered.headers["location"] == "/"
    engine.dispose()


def test_pending_list_shows_only_own_requests_and_escapes_html(tmp_path: Path, monkeypatch):
    client, session_local, engine = _make_test_client(tmp_path, monkeypatch)
    now = datetime.now(UTC)

    with session_local() as db:
        alice = User(id=uuid4(), github_id="alice")
        bob = User(id=uuid4(), github_id="bob")
        db.add_all([alice, bob])
        db.commit()

        policy = PolicyResult(decision="ask", reason="ask", expires_minutes=15)
        alice_req = submit_request(
            alice.id,
            "github_create_issue",
            {"repo": "Hasini101106/gateway-sandbox", "title": "<script>alert(1)</script>"},
            policy,
            db=db,
            now=now,
        )
        submit_request(
            alice.id,
            "github_close_issue",
            {"repo": "Hasini101106/gateway-sandbox", "number": 9},
            policy,
            db=db,
            now=now - timedelta(minutes=20),
        )
        bob_req = submit_request(
            bob.id,
            "github_create_issue",
            {"repo": "bob/secret-repo", "title": "Bob Private Task"},
            policy,
            db=db,
            now=now,
        )

    client.cookies.set(SESSION_COOKIE_NAME, create_session_cookie_value(alice))
    resp = client.get("/approvals")
    assert resp.status_code == 200
    assert str(alice_req.request_id) in resp.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in resp.text
    assert "<script>alert(1)</script>" not in resp.text
    assert str(bob_req.request_id) not in resp.text
    assert "Bob Private Task" not in resp.text
    assert "github_close_issue" not in resp.text
    engine.dispose()


def test_oauth_login_returns_503_when_unconfigured(tmp_path: Path, monkeypatch):
    client, _, engine = _make_test_client(tmp_path, monkeypatch)
    monkeypatch.setattr(settings, "github_oauth_client_id", "")
    monkeypatch.setattr(settings, "github_oauth_client_secret", "")

    resp = client.get("/auth/login", follow_redirects=False)
    assert resp.status_code == 503
    engine.dispose()
