import hmac
import secrets
from typing import Annotated
from urllib.parse import urlencode

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import select

from app.audit.logger import record
from app.auth.sessions import (
    OAUTH_STATE_COOKIE_NAME,
    OAUTH_STATE_MAX_AGE_SECONDS,
    DbSession,
    OptionalHumanSession,
    _cookie_secure,
    clear_session_cookie,
    set_session_cookie,
    sign_oauth_state,
    verify_oauth_state_cookie,
)
from app.config import settings
from app.db.models import User
from app.web.templating import templates

GITHUB_AUTHORIZE_URL = "https://github.com/login/oauth/authorize"
GITHUB_ACCESS_TOKEN_URL = "https://github.com/login/oauth/access_token"
GITHUB_USER_URL = "https://api.github.com/user"

router = APIRouter(tags=["auth"])


def get_oauth_http_client() -> httpx.Client:
    """Create the HTTP client used for GitHub OAuth code exchange and profile fetch."""
    return httpx.Client(timeout=10.0)


def _callback_url() -> str:
    return f"{settings.base_url.rstrip('/')}/auth/callback"


def _exchange_github_code(code: str, client: httpx.Client) -> str:
    with client:
        token_resp = client.post(
            GITHUB_ACCESS_TOKEN_URL,
            data={
                "client_id": settings.github_oauth_client_id,
                "client_secret": settings.github_oauth_client_secret,
                "code": code,
                "redirect_uri": _callback_url(),
            },
            headers={"Accept": "application/json"},
        )
        token_resp.raise_for_status()
        token_data = token_resp.json()
        access_token = token_data.get("access_token") if isinstance(token_data, dict) else None
        if not isinstance(access_token, str) or not access_token:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="GitHub OAuth token exchange failed",
            )

        user_resp = client.get(
            GITHUB_USER_URL,
            headers={
                "Authorization": f"Bearer {access_token}",
                "Accept": "application/vnd.github+json",
                "User-Agent": "mcp-approval-gateway",
            },
        )
        user_resp.raise_for_status()
        user_data = user_resp.json()
        github_login = user_data.get("login") if isinstance(user_data, dict) else None
        if not isinstance(github_login, str) or not github_login.strip():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="GitHub user profile did not include a login",
            )
        return github_login.strip()


@router.get("/", response_class=HTMLResponse)
def landing_page(
    request: Request,
    session_info: OptionalHumanSession,
):
    """Redirect signed-in users to /approvals or show the sign-in page."""
    if session_info is not None:
        return RedirectResponse(url="/approvals", status_code=status.HTTP_303_SEE_OTHER)
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={"oauth_configured": bool(settings.github_oauth_client_id)},
    )


@router.get("/auth/login")
def auth_login():
    """Start the GitHub OAuth sign-in flow with a signed state cookie."""
    if not settings.github_oauth_client_id or not settings.github_oauth_client_secret:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="GitHub OAuth is not configured",
        )

    state = secrets.token_urlsafe(32)
    params = urlencode(
        {
            "client_id": settings.github_oauth_client_id,
            "redirect_uri": _callback_url(),
            "state": state,
            "scope": "read:user",
        }
    )
    response = RedirectResponse(
        url=f"{GITHUB_AUTHORIZE_URL}?{params}",
        status_code=status.HTTP_302_FOUND,
    )
    response.set_cookie(
        key=OAUTH_STATE_COOKIE_NAME,
        value=sign_oauth_state(state),
        max_age=OAUTH_STATE_MAX_AGE_SECONDS,
        httponly=True,
        samesite="lax",
        secure=_cookie_secure(),
        path="/auth",
    )
    return response


@router.get("/auth/callback")
def auth_callback(
    request: Request,
    db: DbSession,
    http_client: Annotated[httpx.Client, Depends(get_oauth_http_client)],
    code: str | None = None,
    state: str | None = None,
):
    """Verify OAuth state, fetch GitHub identity, and issue a human session cookie."""
    if not settings.github_oauth_client_id or not settings.github_oauth_client_secret:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="GitHub OAuth is not configured",
        )

    expected_state = verify_oauth_state_cookie(request.cookies.get(OAUTH_STATE_COOKIE_NAME))
    if not code or not state or expected_state is None or not hmac.compare_digest(expected_state, state):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired OAuth state",
        )

    try:
        github_login = _exchange_github_code(code, http_client)
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"GitHub OAuth request failed: {exc}",
        ) from exc

    user = db.scalar(select(User).where(User.github_id == github_login))
    if user is None:
        user = User(github_id=github_login)
        db.add(user)
        db.commit()
        db.refresh(user)

    record(
        actor=user.github_id,
        event="user_logged_in",
        details={"github_id": user.github_id},
        db=db,
    )

    response = RedirectResponse(url="/approvals", status_code=status.HTTP_303_SEE_OTHER)
    set_session_cookie(response, user)
    response.delete_cookie(key=OAUTH_STATE_COOKIE_NAME, path="/auth")
    return response


@router.post("/auth/logout")
def auth_logout(
    session_info: OptionalHumanSession,
    db: DbSession,
):
    """End the current human session."""
    if session_info is not None:
        user, _ = session_info
        record(
            actor=user.github_id,
            event="user_logged_out",
            details={"github_id": user.github_id},
            db=db,
        )

    response = RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
    clear_session_cookie(response)
    return response
