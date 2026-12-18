from collections.abc import Callable
from contextlib import closing
from typing import Any

import psycopg
import sqlglot
from sqlglot import exp
from sqlglot.errors import SqlglotError

MAX_SQL_ROWS = 100
DEFAULT_SQL_TIMEOUT_MS = 5000


class SQLAdapterError(RuntimeError):
    """Raised when SQL validation, configuration, or execution fails."""


def parse_single_select(sql: str) -> str:
    """Parse sqlglot AST and ensure the query is a single read-only SELECT statement."""
    if not sql or not sql.strip():
        raise SQLAdapterError("SQL query must be non-empty")

    try:
        statements = [s for s in sqlglot.parse(sql, read="postgres") if s is not None]
    except SqlglotError as exc:
        raise SQLAdapterError(f"Invalid SQL syntax: {exc}") from exc

    if len(statements) != 1:
        raise SQLAdapterError("Stacked or multiple SQL statements are not allowed")

    stmt = statements[0]
    if not isinstance(stmt, exp.Select):
        raise SQLAdapterError("Only read-only SELECT statements are allowed in db_query")

    if stmt.args.get("into") is not None:
        raise SQLAdapterError("SELECT INTO is not allowed in db_query")

    if stmt.find(exp.Insert, exp.Update, exp.Delete, exp.Drop, exp.Alter, exp.Create, exp.Command):
        raise SQLAdapterError("Data-modifying or DDL clauses are not allowed in db_query")

    return stmt.sql(dialect="postgres")


def parse_single_mutation(sql: str) -> str:
    """Parse sqlglot AST and ensure a single INSERT/UPDATE/DELETE (with WHERE on UPDATE/DELETE)."""
    if not sql or not sql.strip():
        raise SQLAdapterError("SQL statement must be non-empty")

    try:
        statements = [s for s in sqlglot.parse(sql, read="postgres") if s is not None]
    except SqlglotError as exc:
        raise SQLAdapterError(f"Invalid SQL syntax: {exc}") from exc

    if len(statements) != 1:
        raise SQLAdapterError("Stacked or multiple SQL statements are not allowed")

    stmt = statements[0]
    if not isinstance(stmt, (exp.Insert, exp.Update, exp.Delete)):
        raise SQLAdapterError("Only single INSERT, UPDATE, or DELETE statements are allowed")

    if isinstance(stmt, (exp.Update, exp.Delete)) and stmt.args.get("where") is None:
        raise SQLAdapterError("UPDATE and DELETE statements must include a WHERE clause")

    return stmt.sql(dialect="postgres")


class PsycopgSQLAdapter:
    """PostgreSQL adapter enforcing read-only queries, row limits, and timeouts."""

    def __init__(
        self,
        read_url: str,
        write_url: str = "",
        *,
        max_rows: int = MAX_SQL_ROWS,
        timeout_ms: int = DEFAULT_SQL_TIMEOUT_MS,
        connect_fn: Callable[[str], Any] | None = None,
    ) -> None:
        self._read_url = read_url
        self._write_url = write_url
        self._max_rows = max_rows
        self._timeout_ms = timeout_ms
        self._connect_fn = connect_fn or psycopg.connect

    def query(self, sql: str) -> list[dict[str, Any]]:
        """Execute a single SELECT query with timeout and 100-row cap."""
        normalized_sql = parse_single_select(sql)
        if not self._read_url:
            raise SQLAdapterError("DEMO_DB_READ_URL is not configured")

        try:
            with self._connect_fn(self._read_url) as conn, closing(conn.cursor()) as cur:
                if self._read_url.startswith("postgres"):
                    cur.execute(f"SET LOCAL statement_timeout = '{self._timeout_ms}ms'")
                cur.execute(normalized_sql)
                columns = [desc[0] for desc in (cur.description or ())]
                rows = cur.fetchmany(self._max_rows)
                return [dict(zip(columns, row, strict=False)) for row in rows]
        except SQLAdapterError:
            raise
        except Exception as exc:
            raise SQLAdapterError(f"SQL query failed: {exc}") from exc

    def execute(self, sql: str) -> dict[str, Any]:
        """Execute a single validated INSERT/UPDATE/DELETE using the write role."""
        normalized_sql = parse_single_mutation(sql)
        if not self._write_url:
            raise SQLAdapterError("DEMO_DB_WRITE_URL is not configured")

        try:
            with self._connect_fn(self._write_url) as conn, closing(conn.cursor()) as cur:
                if self._write_url.startswith("postgres"):
                    cur.execute(f"SET LOCAL statement_timeout = '{self._timeout_ms}ms'")
                cur.execute(normalized_sql)
                rowcount = cur.rowcount
                conn.commit()
                return {"rowcount": rowcount, "sql": normalized_sql}
        except SQLAdapterError:
            raise
        except Exception as exc:
            raise SQLAdapterError(f"SQL execution failed: {exc}") from exc


class StubSQLAdapter:
    """Stub SQL adapter used before demo database roles are wired."""

    def query(self, sql: str) -> list[dict[str, Any]]:
        raise NotImplementedError("stub: sql query not implemented")

    def execute(self, sql: str) -> dict[str, Any]:
        raise NotImplementedError("stub: sql execute not implemented")
