from typing import Literal

from app.policy.engine import Decision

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

VALID_TRANSITIONS: dict[RequestState, frozenset[RequestState]] = {
    "received": frozenset({"denied", "pending", "approved"}),
    "pending": frozenset({"approved", "rejected", "expired"}),
    "approved": frozenset({"executing"}),
    "executing": frozenset({"succeeded", "failed", "unknown"}),
    "unknown": frozenset({"succeeded", "failed"}),
    "denied": frozenset(),
    "rejected": frozenset(),
    "expired": frozenset(),
    "succeeded": frozenset(),
    "failed": frozenset(),
}

ALL_STATES: frozenset[RequestState] = frozenset(VALID_TRANSITIONS.keys())

TERMINAL_STATES: frozenset[RequestState] = frozenset(
    state for state, targets in VALID_TRANSITIONS.items() if not targets
)

DECISION_INITIAL_STATES: dict[Decision, RequestState] = {
    "allow": "approved",
    "ask": "pending",
    "deny": "denied",
}


class InvalidStateTransition(ValueError):
    """Raised when a tool request attempts a disallowed state transition."""

    def __init__(self, current_state: str, target_state: str) -> None:
        self.current_state = current_state
        self.target_state = target_state
        super().__init__(f"Invalid state transition: {current_state!r} -> {target_state!r}")


def can_transition(current: RequestState, target: RequestState) -> bool:
    """Return True when transitioning from current to target is permitted."""
    allowed = VALID_TRANSITIONS.get(current)
    if allowed is None:
        return False
    return target in allowed


def transition_state(current: RequestState, target: RequestState) -> RequestState:
    """Validate a state transition and return the target state or raise."""
    if not can_transition(current, target):
        raise InvalidStateTransition(current, target)
    return target


def initial_state_for_decision(decision: Decision) -> RequestState:
    """Map a policy decision to the corresponding post-received request state."""
    target = DECISION_INITIAL_STATES.get(decision)
    if target is None:
        raise ValueError(f"Unknown policy decision: {decision!r}")
    return transition_state("received", target)
