from typing import Any
from uuid import UUID


def record(
    actor: str,
    event: str,
    details: dict[str, Any] | None = None,
    request_id: UUID | None = None,
) -> None:
    """Record a secret-redacted, hash-chained audit event (stub no-op)."""
    return
