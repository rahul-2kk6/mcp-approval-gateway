import asyncio
import sqlite3
from datetime import UTC, datetime
from uuid import uuid4

import pytest

from app.approvals.service import SubmitResult
from app.auth.tokens import reset_current_user, set_current_user
from app.db.models import User
from app.execution.adapters.sql import (
    PsycopgSQLAdapter,
    SQLAdapterError,
    parse_single_mutation,
)
from app.mcp import tools_sql
from app.mcp.server import build_mcp_asgi_app, mcp_server


@pytest.mark.parametrize(
    "bad_sql",
    [
        "",
        "SELECT 1",
        "DROP TABLE items",
        "ALTER TABLE items ADD COLUMN x INT",
        "TRUNCATE TABLE items",
        "UPDATE items SET name = 'b'",
        "DELETE FROM items",
        "INSERT INTO items (name) VALUES ('a'); DROP TABLE items",
    ],
)
def test_parse_single_mutation_refuses_ddl_unscoped_and_stacked(bad_sql):
    with pytest.raises(SQLAdapterError):
        parse_single_mutation(bad_sql)


def test_adapter_execute_runs_mutation_and_requires_write_url(tmp_path):
    db_file = tmp_path / "demo_write.db"
    conn = sqlite3.connect(db_file)
    conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
    conn.execute("INSERT INTO items (id, name) VALUES (1, 'old')")
    conn.commit()
    conn.close()

    adapter = PsycopgSQLAdapter(
        read_url="",
        write_url=str(db_file),
        connect_fn=lambda url: sqlite3.connect(url),
    )
    res = adapter.execute("UPDATE items SET name = 'new' WHERE id = 1")
    assert res["rowcount"] == 1

    verify_conn = sqlite3.connect(db_file)
    row = verify_conn.execute("SELECT name FROM items WHERE id = 1").fetchone()
    verify_conn.close()
    assert row == ("new",)

    unconfigured = PsycopgSQLAdapter(read_url="", write_url="")
    with pytest.raises(SQLAdapterError, match="DEMO_DB_WRITE_URL"):
        unconfigured.execute("INSERT INTO items (name) VALUES ('x')")


def test_db_execute_updates_wait_for_approval_and_drop_is_denied(monkeypatch):
    build_mcp_asgi_app()
    tool_names = {tool.name for tool in asyncio.run(mcp_server.list_tools())}
    assert "db_execute" in tool_names

    req_id = uuid4()
    submitted: list[tuple] = []

    def fake_submit(user_id, tool, args, policy_result):
        submitted.append((user_id, tool, args, policy_result))
        return SubmitResult(
            request_id=req_id,
            state="pending",
            approval_url=f"http://localhost:8000/approvals/{req_id}",
            expires_at=datetime(2027, 1, 1, 10, 10, tzinfo=UTC),
        )

    monkeypatch.setattr(tools_sql, "submit_request", fake_submit)
    monkeypatch.setattr(
        tools_sql,
        "get_sql_adapter",
        lambda: pytest.fail("SQL adapter must not run directly when decision is ask"),
    )

    user = User(id=uuid4(), github_id="member-a", agent_token_hash="h")
    token = set_current_user(user)
    try:
        res = tools_sql.db_execute("UPDATE items SET name = 'b' WHERE id = 1")
        assert res["status"] == "pending"
        assert res["request_id"] == str(req_id)
        assert len(submitted) == 1

        with pytest.raises(PermissionError):
            tools_sql.db_execute("DROP TABLE items")
        with pytest.raises(PermissionError):
            tools_sql.db_execute("DELETE FROM items")
        with pytest.raises(PermissionError):
            tools_sql.db_execute("UPDATE items SET name = 'x' WHERE id = 1; DROP TABLE items")
    finally:
        reset_current_user(token)
