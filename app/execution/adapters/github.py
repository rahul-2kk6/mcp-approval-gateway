from typing import Any


class StubGitHubAdapter:
    """Stub GitHub adapter used before downstream integration is wired."""

    def list_issues(self, repo: str, state: str = "open", limit: int = 20) -> list[dict[str, Any]]:
        raise NotImplementedError("stub: github list_issues not implemented")

    def get_issue(self, repo: str, number: int) -> dict[str, Any]:
        raise NotImplementedError("stub: github get_issue not implemented")

    def create_issue(
        self,
        repo: str,
        title: str,
        body: str,
        request_marker: str | None = None,
    ) -> dict[str, Any]:
        raise NotImplementedError("stub: github create_issue not implemented")

    def add_comment(
        self,
        repo: str,
        number: int,
        body: str,
        request_marker: str | None = None,
    ) -> dict[str, Any]:
        raise NotImplementedError("stub: github add_comment not implemented")

    def close_issue(self, repo: str, number: int) -> dict[str, Any]:
        raise NotImplementedError("stub: github close_issue not implemented")

    def find_by_marker(self, repo: str, marker: str) -> dict[str, Any] | None:
        raise NotImplementedError("stub: github find_by_marker not implemented")
