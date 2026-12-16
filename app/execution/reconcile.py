from typing import Any

from app.approvals.state_machine import transition_state
from app.execution.adapters.base import GitHubAdapter
from app.execution.runner import ExecutionOutcome


def reconcile_unknown_request(
    tool: str,
    args: dict[str, Any],
    request_marker: str,
    github: GitHubAdapter,
) -> ExecutionOutcome:
    """Resolve an 'unknown' request by searching GitHub for its request marker."""
    if tool != "github_create_issue":
        return ExecutionOutcome(
            state=transition_state("unknown", "failed"),
            error=f"Reconciliation is not supported for tool '{tool}'",
        )

    found = github.find_by_marker(args["repo"], request_marker)
    if found is not None:
        return ExecutionOutcome(
            state=transition_state("unknown", "succeeded"),
            result=found,
        )

    return ExecutionOutcome(
        state=transition_state("unknown", "failed"),
        error="Request marker not found; issue was not created",
    )
