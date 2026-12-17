import asyncio
import sqlite3
from uuid import uuid4

import pytest

from app.auth.tokens import reset_current_user, set_current_user
from app.db.models import User
from app.execution.adapters.sql import (
    PsycopgSQLAdapter,
    SQLAdapterError,
    parse_single_select,
)
from app.mcp import tools_sql
from app.mcp.server import build_mcp_asgi_app, mcp_server


@pytest.mark.parametrize(
    "bad_sql",
    [
        "",
        "   ",
        "SELECT 1; SELECT 2",
        "SELECT 1; DROP TABLE items",
        "INSERT INTO items (name) VALUES ('a')",
        "UPDATE items SET name = 'b' WHERE id = 1",
        "DELETE FROM items WHERE id = 1",
        "DROP TABLE items",
        "ALTER TABLE items ADD COLUMN x INT",
        "SELECT * INTO backup_items FROM items",
    ],
)
def test_parse_single_select_refuses_stacked_and_writing_queries(bad_sql):
    with pytest.raises(SQLAdapterError):
        parse_single_select(bad_sql)


def test_adapter_query_returns_capped_rows(tmp_path):
    db_file = tmp_path / "demo.db"
    conn = sqlite3.connect(db_file)
    conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
    conn.executemany("INSERT INTO items (name) VALUES (?)", [(f"item-{i}",) for i in range(150)])
    conn.commit()
    conn.close()

    adapter = PsycopgSQLAdapter(
        read_url=str(db_file),
        connect_fn=lambda url: sqlite3.connect(url),
    )
    rows = adapter.query("SELECT id, name FROM items ORDER BY id")
    assert len(rows) == 100
    assert rows[0] == {"id": 1, "name": "item-0"}

    unconfigured = PsycopgSQLAdapter(read_url="")
    with pytest.raises(SQLAdapterError, match="DEMO_DB_READ_URL"):
        unconfigured.query("SELECT 1")


def test_db_query_mcp_tool_registered_allows_select_and_denies_writes(monkeypatch):
    build_mcp_asgi_app()
    tool_names = {tool.name for tool in asyncio.run(mcp_server.list_tools())}
    assert "db_query" in tool_names

    class FakeSQLAdapter:
        def query(self, sql: str):
            return [{"id": 1, "sql": sql}]

    monkeypatch.setattr(tools_sql, "get_sql_adapter", lambda: FakeSQLAdapter())

    user = User(id=uuid4(), github_id="member-a", agent_token_hash="h")
    token = set_current_user(user)
    try:
        res = tools_sql.db_query("SELECT id FROM items")
        assert res == {"rows": [{"id": 1, "sql": "SELECT id FROM items"}], "count": 1}

        with pytest.raises(PermissionError):
            tools_sql.db_query("SELECT 1; DROP TABLE items")
        with pytest.raises(PermissionError):
            tools_sql.db_query("DELETE FROM items WHERE id = 1")
    finally:
        reset_current_user(token)
