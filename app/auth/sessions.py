import hmac
import secrets
from dataclasses import dataclass
from typing import Annotated
from uuid import UUID

from fastapi import Depends, HTTPException, Request, Response, status
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from sqlalchemy.orm import Session

from app.config import settings
from app.db.models import User
from app.db.session import get_db

SESSION_COOKIE_NAME = "agw_session"
OAUTH_STATE_COOKIE_NAME = "agw_oauth_state"

SESSION_MAX_AGE_SECONDS = 12 * 60 * 60
OAUTH_STATE_MAX_AGE_SECONDS = 10 * 60

_SESSION_SALT = "agw-human-session"
_OAUTH_STATE_SALT = "agw-oauth-state"


@dataclass(frozen=True)
class SessionPayload:
    """Verified human session data extracted from the signed cookie."""

    user_id: UUID
    github_id: str
    csrf_token: str


class HumanSessionRequired(HTTPException):
    """Raised when a human web route is accessed without a valid session."""

    def __init__(self, *, redirect_to_login: bool, detail: str) -> None:
        headers = {"Location": "/"} if redirect_to_login else None
        status_code = status.HTTP_303_SEE_OTHER if redirect_to_login else status.HTTP_401_UNAUTHORIZED
        super().__init__(status_code=status_code, detail=detail, headers=headers)


def _serializer(salt: str) -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(settings.session_secret, salt=salt)


def _cookie_secure() -> bool:
    return settings.base_url.lower().startswith("https://")


def create_session_cookie_value(user: User, csrf_token: str | None = None) -> str:
    """Serialize and sign a human session cookie payload."""
    payload = {
        "user_id": str(user.id),
        "github_id": user.github_id,
        "csrf_token": csrf_token or secrets.token_urlsafe(32),
    }
    return _serializer(_SESSION_SALT).dumps(payload)


def read_session_cookie_value(token: str) -> SessionPayload | None:
    """Verify and decode a signed human session cookie, returning None if invalid."""
    if not token:
        return None
    try:
        data = _serializer(_SESSION_SALT).loads(token, max_age=SESSION_MAX_AGE_SECONDS)
        if not isinstance(data, dict):
            return None
        user_id = UUID(str(data["user_id"]))
        github_id = str(data["github_id"])
        csrf_token = str(data["csrf_token"])
        if not github_id or not csrf_token:
            return None
        return SessionPayload(user_id=user_id, github_id=github_id, csrf_token=csrf_token)
    except (BadSignature, SignatureExpired, KeyError, ValueError, TypeError):
        return None


def set_session_cookie(response: Response, user: User) -> str:
    """Attach a signed HttpOnly human session cookie to the response and return its CSRF token."""
    csrf_token = secrets.token_urlsafe(32)
    signed = create_session_cookie_value(user, csrf_token=csrf_token)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=signed,
        max_age=SESSION_MAX_AGE_SECONDS,
        httponly=True,
        samesite="lax",
        secure=_cookie_secure(),
        path="/",
    )
    return csrf_token


def clear_session_cookie(response: Response) -> None:
    """Expire the human session cookie."""
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")


def sign_oauth_state(state: str) -> str:
    """Sign an OAuth state nonce for storage in an HttpOnly cookie."""
    return _serializer(_OAUTH_STATE_SALT).dumps({"state": state})


def verify_oauth_state_cookie(cookie_value: str | None) -> str | None:
    """Decode a signed OAuth state cookie, returning the state nonce or None."""
    if not cookie_value:
        return None
    try:
        data = _serializer(_OAUTH_STATE_SALT).loads(cookie_value, max_age=OAUTH_STATE_MAX_AGE_SECONDS)
        if not isinstance(data, dict):
            return None
        state = data.get("state")
        return state if isinstance(state, str) and state else None
    except (BadSignature, SignatureExpired, TypeError):
        return None


def get_optional_human_session(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
) -> tuple[User, SessionPayload] | None:
    """Return the authenticated human user and session payload, ignoring Bearer tokens."""
    raw_cookie = request.cookies.get(SESSION_COOKIE_NAME)
    if not raw_cookie:
        return None
    payload = read_session_cookie_value(raw_cookie)
    if payload is None:
        return None
    user = db.get(User, payload.user_id)
    if user is None:
        return None
    return user, payload


def require_human_session(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
) -> tuple[User, SessionPayload]:
    """Enforce a signed human browser session; agent Bearer tokens are never accepted."""
    if request.headers.get("authorization") and not request.cookies.get(SESSION_COOKIE_NAME):
        raise HumanSessionRequired(
            redirect_to_login=False,
            detail="Human browser session required; agent tokens cannot access approval routes",
        )

    session_info = get_optional_human_session(request, db=db)
    if session_info is None:
        raise HumanSessionRequired(
            redirect_to_login=True,
            detail="Authentication required",
        )
    return session_info


OptionalHumanSession = Annotated[tuple[User, SessionPayload] | None, Depends(get_optional_human_session)]
HumanSession = Annotated[tuple[User, SessionPayload], Depends(require_human_session)]
DbSession = Annotated[Session, Depends(get_db)]


def verify_csrf_token(payload: SessionPayload, submitted_token: str | None) -> None:
    """Validate that a submitted form CSRF token matches the signed session token."""
    if not submitted_token or not hmac.compare_digest(payload.csrf_token, submitted_token):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or missing CSRF token",
        )
