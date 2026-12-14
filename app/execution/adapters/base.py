from typing import Any, Protocol


class GitHubAdapter(Protocol):
    """Downstream GitHub operations exposed to the gateway."""

    def list_issues(self, repo: str, state: str = "open", limit: int = 20) -> list[dict[str, Any]]: ...

    def get_issue(self, repo: str, number: int) -> dict[str, Any]: ...

    def create_issue(
        self,
        repo: str,
        title: str,
        body: str,
        request_marker: str | None = None,
    ) -> dict[str, Any]: ...

    def add_comment(
        self,
        repo: str,
        number: int,
        body: str,
        request_marker: str | None = None,
    ) -> dict[str, Any]: ...

    def close_issue(self, repo: str, number: int) -> dict[str, Any]: ...

    def find_by_marker(self, repo: str, marker: str) -> dict[str, Any] | None: ...


class SQLAdapter(Protocol):
    """Downstream PostgreSQL operations exposed to the gateway."""

    def query(self, sql: str) -> list[dict[str, Any]]: ...

    def execute(self, sql: str) -> dict[str, Any]: ...
