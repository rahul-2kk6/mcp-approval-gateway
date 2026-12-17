import contextvars
import hashlib
import hmac
import secrets
from collections.abc import Callable
from contextlib import contextmanager
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.logger import record
from app.db.models import User
from app.db.session import SessionLocal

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


@contextmanager
def _session_scope(db: Session | None):
    if db is not None:
        yield db
        return
    with SessionLocal() as session:
        yield session


def verify_token_in_db(raw_token: str, *, db: Session | None = None) -> User | None:
    """Look up a user by SHA-256 token hash in PostgreSQL."""
    token_hash = hash_token(raw_token)
    with _session_scope(db) as session:
        user = session.scalar(select(User).where(User.agent_token_hash == token_hash))
        if user is None or user.agent_token_hash is None:
            return None
        if not hmac.compare_digest(user.agent_token_hash, token_hash):
            return None
        session.expunge(user)
        return user


def create_agent_token(github_login: str, *, db: Session | None = None) -> str:
    """Create or rotate an agent token for github_login and return the raw token once."""
    login = github_login.strip()
    if not login:
        raise ValueError("github_login must be non-empty")

    raw_token = generate_token()
    token_hash = hash_token(raw_token)

    with _session_scope(db) as session:
        user = session.scalar(select(User).where(User.github_id == login))
        if user is None:
            user = User(id=uuid4(), github_id=login, agent_token_hash=token_hash)
            session.add(user)
        else:
            user.agent_token_hash = token_hash
        session.commit()

    record(actor=login, event="token_created", details={"github_id": login})
    return raw_token


def revoke_agent_token(github_login: str, *, db: Session | None = None) -> None:
    """Revoke the active agent token for github_login."""
    login = github_login.strip()
    if not login:
        raise ValueError("github_login must be non-empty")

    with _session_scope(db) as session:
        user = session.scalar(select(User).where(User.github_id == login))
        if user is None:
            raise LookupError(f"User '{login}' not found")
        user.agent_token_hash = None
        session.commit()

    record(actor=login, event="token_revoked", details={"github_id": login})


def set_current_user(user: User | None) -> contextvars.Token[User | None]:
    """Bind the authenticated user to the current async/request context."""
    return _current_user.set(user)


def reset_current_user(token: contextvars.Token[User | None]) -> None:
    """Restore the previous user context after a request completes."""
    _current_user.reset(token)


def get_current_user() -> User | None:
    """Return the authenticated user for the current MCP request, if any."""
    return _current_user.get()
