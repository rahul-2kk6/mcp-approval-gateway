import contextvars
import hashlib
import hmac
import secrets
from collections.abc import Callable
from functools import lru_cache

from sqlalchemy import create_engine, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.config import settings
from app.db.models import User

_current_user: contextvars.ContextVar[User | None] = contextvars.ContextVar(
    "current_agent_user",
    default=None,
)

TokenVerifier = Callable[[str], User | None]


def generate_token() -> str:
    """Generate a high-entropy raw agent token."""
    return f"agw_{secrets.token_urlsafe(32)}"


def hash_token(raw_token: str) -> str:
    """Return the SHA-256 hex digest of a raw agent token."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def extract_bearer_token(authorization: str | None) -> str | None:
    """Extract the bearer token from an Authorization header, or return None."""
    if not authorization:
        return None
    parts = authorization.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    token = parts[1].strip()
    return token or None


@lru_cache(maxsize=1)
def _get_engine() -> Engine:
    return create_engine(settings.database_url, pool_pre_ping=True)


def verify_token_in_db(raw_token: str) -> User | None:
    """Look up a user by SHA-256 token hash in PostgreSQL."""
    token_hash = hash_token(raw_token)
    with Session(_get_engine()) as session:
        user = session.scalar(select(User).where(User.agent_token_hash == token_hash))
        if user is None or user.agent_token_hash is None:
            return None
        if not hmac.compare_digest(user.agent_token_hash, token_hash):
            return None
        session.expunge(user)
        return user


def set_current_user(user: User | None) -> contextvars.Token[User | None]:
    """Bind the authenticated user to the current async/request context."""
    return _current_user.set(user)


def reset_current_user(token: contextvars.Token[User | None]) -> None:
    """Restore the previous user context after a request completes."""
    _current_user.reset(token)


def get_current_user() -> User | None:
    """Return the authenticated user for the current MCP request, if any."""
    return _current_user.get()
