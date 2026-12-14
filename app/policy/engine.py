from typing import Any, Literal

from pydantic import BaseModel

Decision = Literal["allow", "ask", "deny"]


class PolicyResult(BaseModel):
    """Result of evaluating a tool call against policy rules."""

    decision: Decision
    reason: str
    policy_version: int = 1
    expires_minutes: int | None = None


def evaluate(tool: str, args: dict[str, Any]) -> PolicyResult:
    """Evaluate a tool call and its arguments against the active policy."""
    return PolicyResult(
        decision="deny",
        reason=f"stub: policy engine not implemented for tool '{tool}'",
        policy_version=1,
    )
