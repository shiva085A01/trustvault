"""FastAPI dependencies for authentication, admin enforcement, and CSRF verification."""

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.auth.csrf import resolve_csrf_scope, verify_csrf_token
from app.auth.sessions import SESSION_COOKIE_NAME, get_session_and_user
from app.config import get_settings
from app.db import get_db
from app.models import User


def get_optional_user(
    request: Request,
    db: Session = Depends(get_db, scope="function"),
) -> User | None:
    """Resolve the signed-in user from the server-side session cookie, if valid."""
    cached = getattr(request.state, "_resolved_user_sentinel", False)
    if cached:
        return getattr(request.state, "user", None)

    request.state._resolved_user_sentinel = True
    request.state.user = None
    request.state.session_hash = None

    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    if not raw_token:
        return None

    result = get_session_and_user(db, raw_token)
    if result is None:
        # Persist deletion of any expired session row cleanly.
        db.commit()
        return None

    session_row, user_row = result
    request.state.user = user_row
    request.state.actor_id = user_row.id
    request.state.session_hash = session_row.id_hash
    return user_row


def require_user(user: User | None = Depends(get_optional_user)) -> User:
    """Require an authenticated user; default is deny (401)."""
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )
    return user


def require_admin(user: User = Depends(require_user)) -> User:
    """Require an authenticated admin user; ordinary users receive 403."""
    if not user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin access required.",
        )
    return user


async def verify_csrf(
    request: Request,
    _: User | None = Depends(get_optional_user),
) -> None:
    """Verify the CSRF token on state-changing requests before running route handlers."""
    settings = get_settings()
    scope = resolve_csrf_scope(request)
    token = request.headers.get("x-csrf-token", "")
    if not token:
        form = await request.form()
        raw_value = form.get("csrf_token")
        token = raw_value if isinstance(raw_value, str) else ""

    if not scope or not verify_csrf_token(settings.secret_key, scope, token):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or missing CSRF token.",
        )


def require_authenticated_csrf(
    _: User = Depends(require_user),
    __: None = Depends(verify_csrf),
) -> None:
    """Enforce authentication (401) before CSRF verification (403) on protected POSTs."""
    return None
