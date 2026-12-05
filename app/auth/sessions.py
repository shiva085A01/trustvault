"""Server-side opaque session tokens (only SHA-256 hashes are stored in Postgres)."""

import hashlib
import secrets
import uuid
from datetime import UTC, datetime, timedelta

from fastapi import Response
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.config import Settings
from app.models import User, UserSession

SESSION_COOKIE_NAME = "tv_session"


def generate_session_token() -> str:
    """Generate a CSPRNG 256-bit opaque session identifier."""
    return secrets.token_urlsafe(32)


def hash_session_token(raw_token: str) -> str:
    """Compute the SHA-256 hex digest stored in `sessions.id_hash`."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def create_session(db: Session, user_id: uuid.UUID, ttl_hours: int) -> tuple[str, UserSession]:
    """Insert a new server-side session row and return `(raw_token, row)`."""
    raw_token = generate_session_token()
    now = datetime.now(UTC)
    row = UserSession(
        id_hash=hash_session_token(raw_token),
        user_id=user_id,
        created_at=now,
        expires_at=now + timedelta(hours=ttl_hours),
    )
    db.add(row)
    db.flush()
    return raw_token, row


def rotate_session(
    db: Session, old_raw_token: str | None, user_id: uuid.UUID, ttl_hours: int
) -> tuple[str, UserSession]:
    """Invalidate any pre-existing session and issue a fresh token (anti-fixation)."""
    if old_raw_token:
        invalidate_session(db, old_raw_token)
    return create_session(db, user_id=user_id, ttl_hours=ttl_hours)


def get_session_and_user(db: Session, raw_token: str) -> tuple[UserSession, User] | None:
    """Look up an active, non-expired session and its user directly from Postgres."""
    if not raw_token:
        return None
    token_hash = hash_session_token(raw_token)
    now = datetime.now(UTC)
    stmt = (
        select(UserSession, User)
        .join(User, User.id == UserSession.user_id)
        .where(UserSession.id_hash == token_hash)
    )
    row = db.execute(stmt).first()
    if row is None:
        return None
    session_row, user_row = row
    expires_at = session_row.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=UTC)
    if expires_at <= now:
        db.delete(session_row)
        db.flush()
        return None
    return session_row, user_row


def invalidate_session(db: Session, raw_token: str) -> None:
    """Delete a session row immediately on logout or rotation."""
    if not raw_token:
        return
    token_hash = hash_session_token(raw_token)
    db.execute(delete(UserSession).where(UserSession.id_hash == token_hash))
    db.flush()


def set_session_cookie(response: Response, raw_token: str, settings: Settings) -> None:
    """Attach the HttpOnly, SameSite=Lax session cookie to an HTTP response."""
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_token,
        max_age=settings.session_ttl_hours * 3600,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        path="/",
    )


def clear_session_cookie(response: Response, settings: Settings) -> None:
    """Clear the session cookie on logout."""
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        path="/",
    )
