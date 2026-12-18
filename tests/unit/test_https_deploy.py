from pathlib import Path
from urllib.parse import parse_qs, urlparse
from uuid import uuid4

import httpx
import yaml
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.auth.oauth import get_oauth_http_client
from app.auth.sessions import OAUTH_STATE_COOKIE_NAME, SESSION_COOKIE_NAME
from app.config import settings
from app.db.base import Base
from app.db.models import User
from app.db.session import get_db
from app.main import create_app

ROOT_DIR = Path(__file__).resolve().parents[2]


class _ComposeLoader(yaml.SafeLoader):
    pass


_ComposeLoader.add_constructor("!reset", lambda loader, node: loader.construct_sequence(node))


def test_caddyfile_and_prod_compose_configs_are_valid():
    caddyfile = (ROOT_DIR / "Caddyfile").read_text(encoding="utf-8")
    assert "reverse_proxy app:8000" in caddyfile

    prod_compose = yaml.load(
        (ROOT_DIR / "docker-compose.prod.yml").read_text(encoding="utf-8"),
        Loader=_ComposeLoader,
    )
    assert "caddy" in prod_compose["services"]
    assert "443:443" in prod_compose["services"]["caddy"]["ports"]
    assert prod_compose["services"]["app"]["expose"] == ["8000"]


def test_https_base_url_enables_secure_cookies_hsts_and_mcp_host(tmp_path: Path, monkeypatch):
    engine = create_engine(
        f"sqlite+pysqlite:///{tmp_path / 'https.db'}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(engine)
    session_local = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

    monkeypatch.setattr(settings, "base_url", "https://demo.trycloudflare.com")
    monkeypatch.setattr(settings, "session_secret", "https-test-secret")
    monkeypatch.setattr(settings, "github_oauth_client_id", "cid")
    monkeypatch.setattr(settings, "github_oauth_client_secret", "csecret")

    user = User(id=uuid4(), github_id="hasini", agent_token_hash="h")
    application = create_app(token_verifier=lambda tok: user if tok == "tok" else None)

    def override_get_db():
        with session_local() as db:
            yield db

    def oauth_handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "github.com":
            return httpx.Response(200, json={"access_token": "gho_123"})
        return httpx.Response(200, json={"login": "hasini"})

    application.dependency_overrides[get_db] = override_get_db
    application.dependency_overrides[get_oauth_http_client] = lambda: httpx.Client(
        transport=httpx.MockTransport(oauth_handler)
    )

    with TestClient(application, base_url="https://demo.trycloudflare.com") as client:
        health = client.get("/healthz")
        assert health.status_code == 200
        assert health.headers["x-content-type-options"] == "nosniff"
        assert health.headers["x-frame-options"] == "DENY"
        assert "max-age=" in health.headers["strict-transport-security"]

        login = client.get("/auth/login", follow_redirects=False)
        assert login.status_code == 302
        oauth_cookie = login.headers.get("set-cookie", "")
        assert OAUTH_STATE_COOKIE_NAME in oauth_cookie
        assert "Secure" in oauth_cookie
        assert "HttpOnly" in oauth_cookie

        state = parse_qs(urlparse(login.headers["location"]).query)["state"][0]
        assert (
            parse_qs(urlparse(login.headers["location"]).query)["redirect_uri"][0]
            == "https://demo.trycloudflare.com/auth/callback"
        )

        cb = client.get("/auth/callback", params={"code": "c1", "state": state}, follow_redirects=False)
        assert cb.status_code == 303
        session_cookie = cb.headers.get("set-cookie", "")
        assert SESSION_COOKIE_NAME in session_cookie
        assert "Secure" in session_cookie
        assert "HttpOnly" in session_cookie

        # Configured HTTPS host must succeed on /mcp, while unknown Host must still be blocked (421).
        mcp_ok = client.post(
            "/mcp",
            headers={
                "Authorization": "Bearer tok",
                "Accept": "application/json, text/event-stream",
                "Origin": "https://demo.trycloudflare.com",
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
        assert mcp_ok.status_code == 200

        mcp_bad_host = client.post(
            "/mcp",
            headers={
                "Host": "evil.attacker.com",
                "Authorization": "Bearer tok",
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
        assert mcp_bad_host.status_code == 421

    engine.dispose()
