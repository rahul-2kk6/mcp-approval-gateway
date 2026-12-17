from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import httpx

from app.approvals.service import RequestState
from app.approvals.state_machine import transition_state
from app.execution.adapters.base import GitHubAdapter, SQLAdapter


class UnknownToolError(ValueError):
    """Raised when attempting to execute an unsupported tool name."""


class UnknownOutcomeError(RuntimeError):
    """Raised when downstream execution ends with an ambiguous outcome."""


@dataclass(frozen=True)
class ExecutionOutcome:
    """Result of attempting downstream execution through the state machine."""

    state: RequestState
    result: dict[str, Any] | None = None
    error: str | None = None


def dispatch_to_adapter(
    tool: str,
    args: dict[str, Any],
    github: GitHubAdapter | None = None,
    sql: SQLAdapter | None = None,
    request_marker: str | None = None,
) -> dict[str, Any]:
    """Invoke the matching GitHub or SQL adapter method for a validated tool call."""
    github_handlers: dict[str, Callable[[GitHubAdapter], dict[str, Any]]] = {
        "github_list_issues": lambda gh: {"items": gh.list_issues(**args)},
        "github_get_issue": lambda gh: gh.get_issue(**args),
        "github_create_issue": lambda gh: gh.create_issue(
            **args,
            request_marker=request_marker,
        ),
        "github_add_comment": lambda gh: gh.add_comment(
            **args,
            request_marker=request_marker,
        ),
        "github_close_issue": lambda gh: gh.close_issue(**args),
    }
    if tool in github_handlers:
        if github is None:
            raise RuntimeError(f"GitHub adapter is required for tool '{tool}'")
        return github_handlers[tool](github)

    sql_handlers: dict[str, Callable[[SQLAdapter], dict[str, Any]]] = {
        "db_query": lambda db: {"rows": db.query(**args)},
        "db_execute": lambda db: db.execute(**args),
    }
    if tool in sql_handlers:
        if sql is None:
            raise RuntimeError(f"SQL adapter is required for tool '{tool}'")
        return sql_handlers[tool](sql)

    raise UnknownToolError(f"Unsupported tool for downstream execution: '{tool}'")


def _is_timeout_error(exc: BaseException) -> bool:
    """Return True when exc or its cause chain indicates a downstream timeout."""
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, (TimeoutError, httpx.TimeoutException)):
            return True
        current = current.__cause__ or current.__context__
    return False


def execute_with_state_machine(
    current_state: RequestState,
    tool: str,
    args: dict[str, Any],
    github: GitHubAdapter | None = None,
    sql: SQLAdapter | None = None,
    request_marker: str | None = None,
) -> ExecutionOutcome:
    """Claim an approved request, execute it once via an adapter, and return final state."""
    state = transition_state(current_state, "executing")
    try:
        result = dispatch_to_adapter(
            tool=tool,
            args=args,
            github=github,
            sql=sql,
            request_marker=request_marker,
        )
    except UnknownOutcomeError as exc:
        return ExecutionOutcome(
            state=transition_state(state, "unknown"),
            error=str(exc) or exc.__class__.__name__,
        )
    except Exception as exc:  # noqa: BLE001 - transition executing -> unknown/failed on adapter error
        if _is_timeout_error(exc):
            return ExecutionOutcome(
                state=transition_state(state, "unknown"),
                error=str(exc) or exc.__class__.__name__,
            )
        return ExecutionOutcome(
            state=transition_state(state, "failed"),
            error=str(exc) or exc.__class__.__name__,
        )

    return ExecutionOutcome(
        state=transition_state(state, "succeeded"),
        result=result,
    )
