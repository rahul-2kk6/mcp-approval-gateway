from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel

from app.policy.engine import PolicyResult

RequestState = Literal[
    "received",
    "denied",
    "pending",
    "approved",
    "rejected",
    "expired",
    "executing",
    "succeeded",
    "failed",
    "unknown",
]


class SubmitResult(BaseModel):
    """Response returned after submitting a tool call to the approval service."""

    request_id: UUID
    state: RequestState
    approval_url: str | None = None
    expires_at: datetime | None = None


class RequestStatus(BaseModel):
    """Status view returned to the requesting agent."""

    request_id: UUID
    tool: str
    state: RequestState
    decision: str
    expires_at: datetime | None = None
    result: dict[str, Any] | None = None


def submit_request(
    user_id: UUID,
    tool: str,
    args: dict[str, Any],
    policy_result: PolicyResult,
) -> SubmitResult:
    """Persist a validated, policy-evaluated tool call and return its initial state."""
    raise NotImplementedError("stub: approval service submit_request not implemented")


def get_status(user_id: UUID, request_id: UUID) -> RequestStatus:
    """Fetch the status of a tool request owned by user_id."""
    raise NotImplementedError("stub: approval service get_status not implemented")
