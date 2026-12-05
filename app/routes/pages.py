"""Public landing, signup, login, and logout routes."""

from fastapi import APIRouter, Depends, Form, Request, Response, status
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import append_audit_entry
from app.auth.dependencies import (
    get_optional_user,
    require_authenticated_csrf,
    require_user,
    verify_csrf,
)
from app.auth.passwords import (
    hash_password,
    validate_password_policy,
    verify_dummy_password,
    verify_password,
)
from app.auth.rate_limit import auth_rate_limiter
from app.auth.sessions import (
    SESSION_COOKIE_NAME,
    clear_session_cookie,
    create_session,
    invalidate_session,
    rotate_session,
    set_session_cookie,
)
from app.config import get_settings
from app.db import get_db
from app.models import AuditOutcome, User
from app.web import client_ip_from_request, render_template

router = APIRouter()


def _normalize_email(raw_email: str) -> str:
    return raw_email.strip().lower()


def _is_valid_email(email: str) -> bool:
    if not email or len(email) > 320 or any(ch.isspace() for ch in email):
        return False
    local, sep, domain = email.partition("@")
    return bool(sep and local and "." in domain and not domain.startswith("."))


@router.get("/")
def home(user: User | None = Depends(get_optional_user)) -> RedirectResponse:
    """Redirect signed-in users to My Documents and guests to login."""
    target = "/documents" if user is not None else "/login"
    return RedirectResponse(url=target, status_code=status.HTTP_303_SEE_OTHER)


@router.get("/signup")
def signup_page(request: Request, user: User | None = Depends(get_optional_user)) -> Response:
    if user is not None:
        return RedirectResponse(url="/documents", status_code=status.HTTP_303_SEE_OTHER)
    return render_template(
        request, "signup.html", {"error": None, "email": ""}, ensure_anon_csrf=True
    )


@router.post("/signup", dependencies=[Depends(verify_csrf)])
def signup_submit(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
) -> Response:
    settings = get_settings()
    ip = client_ip_from_request(request)
    allowed, retry_after = auth_rate_limiter.check_and_record(
        f"signup:{ip}",
        max_attempts=settings.signup_rate_limit_max,
        window_seconds=settings.signup_rate_limit_window_seconds,
    )
    if not allowed:
        resp = render_template(
            request,
            "signup.html",
            {"error": "Too many signup attempts. Please wait and try again.", "email": ""},
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            ensure_anon_csrf=True,
        )
        resp.headers["Retry-After"] = str(retry_after)
        return resp

    normalized_email = _normalize_email(email)
    if not _is_valid_email(normalized_email):
        return render_template(
            request,
            "signup.html",
            {"error": "Please enter a valid email address.", "email": normalized_email},
            status_code=status.HTTP_400_BAD_REQUEST,
            ensure_anon_csrf=True,
        )

    policy_error = validate_password_policy(password)
    if policy_error:
        return render_template(
            request,
            "signup.html",
            {"error": policy_error, "email": normalized_email},
            status_code=status.HTTP_400_BAD_REQUEST,
            ensure_anon_csrf=True,
        )

    existing = db.execute(select(User).where(User.email == normalized_email)).scalar_one_or_none()
    if existing is not None:
        return render_template(
            request,
            "signup.html",
            {
                "error": "Unable to create an account with that email.",
                "email": normalized_email,
            },
            status_code=status.HTTP_400_BAD_REQUEST,
            ensure_anon_csrf=True,
        )

    # Always create ordinary users via public signup; admin accounts require CLI bootstrap.
    user = User(
        email=normalized_email,
        password_hash=hash_password(password),
        is_admin=False,
    )
    db.add(user)
    db.flush()

    raw_token, _ = create_session(db, user_id=user.id, ttl_hours=settings.session_ttl_hours)
    append_audit_entry(
        db,
        actor_id=user.id,
        action="signup",
        outcome=AuditOutcome.ALLOWED,
        detail={"ip": ip},
    )
    db.commit()

    response = RedirectResponse(url="/documents", status_code=status.HTTP_303_SEE_OTHER)
    set_session_cookie(response, raw_token, settings)
    return response


@router.get("/login")
def login_page(request: Request, user: User | None = Depends(get_optional_user)) -> Response:
    if user is not None:
        return RedirectResponse(url="/documents", status_code=status.HTTP_303_SEE_OTHER)
    return render_template(
        request, "login.html", {"error": None, "email": ""}, ensure_anon_csrf=True
    )


@router.post("/login", dependencies=[Depends(verify_csrf)])
def login_submit(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
) -> Response:
    settings = get_settings()
    ip = client_ip_from_request(request)
    normalized_email = _normalize_email(email)

    ip_allowed, ip_retry = auth_rate_limiter.check_and_record(
        f"login_ip:{ip}",
        max_attempts=settings.login_rate_limit_max * 3,
        window_seconds=settings.login_rate_limit_window_seconds,
    )
    acct_allowed, acct_retry = auth_rate_limiter.check_and_record(
        f"login_acct:{ip}:{normalized_email}",
        max_attempts=settings.login_rate_limit_max,
        window_seconds=settings.login_rate_limit_window_seconds,
    )
    if not ip_allowed or not acct_allowed:
        resp = render_template(
            request,
            "login.html",
            {
                "error": "Too many login attempts. Please try again later.",
                "email": normalized_email,
            },
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            ensure_anon_csrf=True,
        )
        resp.headers["Retry-After"] = str(max(ip_retry, acct_retry))
        return resp

    user = db.execute(select(User).where(User.email == normalized_email)).scalar_one_or_none()
    password_ok = (
        verify_password(user.password_hash, password)
        if user is not None
        else verify_dummy_password(password)
    )

    if not password_ok or user is None:
        append_audit_entry(
            db,
            actor_id=user.id if user is not None else None,
            action="login",
            outcome=AuditOutcome.DENIED,
            detail={"reason": "invalid_credentials", "ip": ip},
        )
        db.commit()
        return render_template(
            request,
            "login.html",
            {"error": "Invalid email or password.", "email": normalized_email},
            status_code=status.HTTP_401_UNAUTHORIZED,
            ensure_anon_csrf=True,
        )

    old_token = request.cookies.get(SESSION_COOKIE_NAME)
    new_token, _ = rotate_session(
        db, old_raw_token=old_token, user_id=user.id, ttl_hours=settings.session_ttl_hours
    )
    append_audit_entry(
        db,
        actor_id=user.id,
        action="login",
        outcome=AuditOutcome.ALLOWED,
        detail={"ip": ip},
    )
    db.commit()

    response = RedirectResponse(url="/documents", status_code=status.HTTP_303_SEE_OTHER)
    set_session_cookie(response, new_token, settings)
    return response


@router.post("/logout", dependencies=[Depends(require_authenticated_csrf)])
def logout(
    request: Request,
    current_user: User = Depends(require_user),
    db: Session = Depends(get_db),
) -> RedirectResponse:
    settings = get_settings()
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    if raw_token:
        invalidate_session(db, raw_token)
    append_audit_entry(
        db,
        actor_id=current_user.id,
        action="logout",
        outcome=AuditOutcome.ALLOWED,
    )
    db.commit()

    response = RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    clear_session_cookie(response, settings)
    return response
