from typing import Any


class StubSQLAdapter:
    """Stub SQL adapter used before demo database roles are wired."""

    def query(self, sql: str) -> list[dict[str, Any]]:
        raise NotImplementedError("stub: sql query not implemented")

    def execute(self, sql: str) -> dict[str, Any]:
        raise NotImplementedError("stub: sql execute not implemented")
