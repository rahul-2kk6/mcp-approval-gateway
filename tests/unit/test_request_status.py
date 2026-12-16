import asyncio
from uuid import uuid4

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.approvals import service
from app.approvals.service import RequestNotFoundError, submit_request
from app.auth.tokens import reset_current_user, set_current_user
from app.db.base import Base
from app.db.models import User
from app.mcp import tools_status
from app.mcp.previews import build_tool_preview
from app.mcp.schemas import ToolValidationError
from app.mcp.server import build_mcp_asgi_app, mcp_server
from app.policy.engine import PolicyResult


def test_get_request_status_tool_registered():
    build_mcp_asgi_app()
    tool_names = {tool.name for tool in asyncio.run(mcp_server.list_tools())}
    assert "get_request_status" in tool_names


def test_get_request_status_returns_own_and_hides_other_users_request(monkeypatch):
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    test_session_local = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )
    monkeypatch.setattr(service, "SessionLocal", test_session_local)

    user_a = User(id=uuid4(), github_id="user-a", agent_token_hash="ha")
    user_b = User(id=uuid4(), github_id="user-b", agent_token_hash="hb")
    with test_session_local() as db:
        db.add_all([user_a, user_b])
        db.commit()

    submitted = submit_request(
        user_a.id,
        "github_create_issue",
        {"repo": "naani-code143/gateway-sandbox", "title": "Secret", "body": "x"},
        PolicyResult(decision="ask", reason="ask", expires_minutes=15),
    )

    token_a = set_current_user(user_a)
    try:
        status_a = tools_status.get_request_status(str(submitted.request_id))
    finally:
        reset_current_user(token_a)

    assert status_a["request_id"] == str(submitted.request_id)
    assert status_a["tool"] == "github_create_issue"
    assert status_a["state"] == "pending"
    assert status_a["decision"] == "ask"

    token_b = set_current_user(user_b)
    try:
        with pytest.raises(RequestNotFoundError):
            tools_status.get_request_status(str(submitted.request_id))
    finally:
        reset_current_user(token_b)


def test_get_request_status_rejects_invalid_uuid_and_unauthenticated():
    with pytest.raises(ToolValidationError):
        tools_status.get_request_status("not-a-uuid")

    with pytest.raises(PermissionError):
        tools_status.get_request_status(str(uuid4()))


def test_build_tool_preview_formats_all_write_tools():
    p1 = build_tool_preview("github_create_issue", {"repo": "a/b", "title": "Bug", "body": ""})
    assert "a/b" in p1["summary"]
    assert p1["arguments"]["title"] == "Bug"

    p2 = build_tool_preview("github_close_issue", {"repo": "a/b", "number": 5})
    assert "a/b#5" in p2["summary"]

    p3 = build_tool_preview("db_execute", {"sql": "DELETE FROM items WHERE id = 1"})
    assert "SQL" in p3["summary"]
