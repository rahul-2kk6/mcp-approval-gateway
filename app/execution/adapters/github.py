import re
from typing import Any

import httpx

_REPO_PATTERN = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


class GitHubAdapterError(RuntimeError):
    """Raised when a GitHub API request fails or inputs are invalid."""


def _validate_repo(repo: str) -> str:
    if not _REPO_PATTERN.match(repo) or ".." in repo:
        raise GitHubAdapterError(f"Invalid repository format: {repo!r} (expected 'owner/repo')")
    owner, name = repo.split("/", 1)
    if owner in {".", ".."} or name in {".", ".."}:
        raise GitHubAdapterError(f"Invalid repository format: {repo!r} (expected 'owner/repo')")
    return repo


def _normalize_issue(item: dict[str, Any], *, include_body: bool) -> dict[str, Any]:
    issue: dict[str, Any] = {
        "number": item["number"],
        "title": item["title"],
        "state": item["state"],
        "url": item["html_url"],
        "user": (item.get("user") or {}).get("login"),
        "labels": [label["name"] for label in item.get("labels", []) if "name" in label],
        "created_at": item.get("created_at"),
        "updated_at": item.get("updated_at"),
    }
    if include_body:
        issue["body"] = item.get("body") or ""
    return issue


class HttpxGitHubAdapter:
    """GitHub REST API adapter backed by httpx."""

    def __init__(
        self,
        token: str,
        *,
        base_url: str = "https://api.github.com",
        timeout: float = 10.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if not token:
            raise GitHubAdapterError("GITHUB_TOKEN is not configured")
        self._client = httpx.Client(
            base_url=base_url,
            timeout=timeout,
            transport=transport,
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )

    def _request_json(self, method: str, path: str, **kwargs: Any) -> Any:
        try:
            response = self._client.request(method, path, **kwargs)
            response.raise_for_status()
        except httpx.HTTPStatusError as exc:
            raise GitHubAdapterError(
                f"GitHub API error {exc.response.status_code} on {path}"
            ) from exc
        except httpx.HTTPError as exc:
            raise GitHubAdapterError(f"GitHub request failed on {path}: {exc}") from exc
        return response.json()

    def list_issues(self, repo: str, state: str = "open", limit: int = 20) -> list[dict[str, Any]]:
        """List issues in a GitHub repository (excluding pull requests)."""
        _validate_repo(repo)
        if state not in {"open", "closed", "all"}:
            raise GitHubAdapterError(f"Invalid issue state: {state!r}")
        if not 1 <= limit <= 100:
            raise GitHubAdapterError("limit must be between 1 and 100")

        items = self._request_json(
            "GET",
            f"/repos/{repo}/issues",
            params={"state": state, "per_page": limit},
        )
        return [
            _normalize_issue(item, include_body=False)
            for item in items
            if "pull_request" not in item
        ]

    def get_issue(self, repo: str, number: int) -> dict[str, Any]:
        """Fetch a single GitHub issue by number."""
        _validate_repo(repo)
        if number < 1:
            raise GitHubAdapterError("Issue number must be >= 1")

        item = self._request_json("GET", f"/repos/{repo}/issues/{number}")
        return _normalize_issue(item, include_body=True)

    def create_issue(
        self,
        repo: str,
        title: str,
        body: str = "",
        request_marker: str | None = None,
    ) -> dict[str, Any]:
        """Create a GitHub issue, optionally embedding a reconciliation marker."""
        _validate_repo(repo)
        if not title or not title.strip():
            raise GitHubAdapterError("Issue title must be non-empty")

        final_body = body
        if request_marker:
            marker_comment = f"<!-- gateway-request:{request_marker} -->"
            if marker_comment not in final_body:
                final_body = f"{final_body}\n\n{marker_comment}".strip()

        item = self._request_json(
            "POST",
            f"/repos/{repo}/issues",
            json={"title": title.strip(), "body": final_body},
        )
        return _normalize_issue(item, include_body=True)

    def add_comment(
        self,
        repo: str,
        number: int,
        body: str,
        request_marker: str | None = None,
    ) -> dict[str, Any]:
        """Add a comment to an existing GitHub issue."""
        _validate_repo(repo)
        if number < 1:
            raise GitHubAdapterError("Issue number must be >= 1")
        if not body or not body.strip():
            raise GitHubAdapterError("Comment body must be non-empty")

        final_body = body.strip()
        if request_marker:
            marker_comment = f"<!-- gateway-request:{request_marker} -->"
            if marker_comment not in final_body:
                final_body = f"{final_body}\n\n{marker_comment}"

        item = self._request_json(
            "POST",
            f"/repos/{repo}/issues/{number}/comments",
            json={"body": final_body},
        )
        return {
            "id": item["id"],
            "url": item["html_url"],
            "body": item.get("body") or "",
            "user": (item.get("user") or {}).get("login"),
            "created_at": item.get("created_at"),
            "updated_at": item.get("updated_at"),
        }

    def close_issue(
        self,
        repo: str,
        number: int,
        expected_updated_at: str | None = None,
    ) -> dict[str, Any]:
        """Close a GitHub issue, refusing if it changed since preview."""
        _validate_repo(repo)
        if number < 1:
            raise GitHubAdapterError("Issue number must be >= 1")

        if expected_updated_at is not None:
            current = self.get_issue(repo, number)
            if current.get("updated_at") != expected_updated_at:
                raise GitHubAdapterError(
                    "Issue changed since preview; please submit a new request"
                )

        item = self._request_json(
            "PATCH",
            f"/repos/{repo}/issues/{number}",
            json={"state": "closed"},
        )
        return _normalize_issue(item, include_body=True)

    def find_by_marker(self, repo: str, marker: str) -> dict[str, Any] | None:
        """Find a created GitHub issue by its embedded gateway-request marker."""
        _validate_repo(repo)
        if not marker or not marker.strip():
            raise GitHubAdapterError("Request marker must be non-empty")

        needle = f"<!-- gateway-request:{marker.strip()} -->"
        items = self._request_json(
            "GET",
            f"/repos/{repo}/issues",
            params={"state": "all", "per_page": 50},
        )
        for item in items:
            if "pull_request" in item:
                continue
            if needle in (item.get("body") or ""):
                return _normalize_issue(item, include_body=True)
        return None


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
