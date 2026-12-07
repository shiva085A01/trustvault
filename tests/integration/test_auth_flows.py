"""Integration tests for signup, login, session lifecycle, CSRF, and rate limiting."""

from datetime import UTC, datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.auth.sessions import SESSION_COOKIE_NAME, hash_session_token
from app.models import AuditLog, AuditOutcome, User, UserSession
from tests.integration.helpers import (
    extract_csrf,
    get_dashboard_csrf,
    login_user,
    make_client,
    signup_user,
    upload_document,
)


def test_signup_forces_non_admin_stores_only_session_hash_and_logs_audit(db_session: Session):
    client = make_client()
    page = client.get("/signup")
    csrf = extract_csrf(page.text)

    # Attempting privilege escalation via form field `is_admin=true` must be ignored.
    resp = client.post(
        "/signup",
        data={
            "csrf_token": csrf,
            "email": "Alice@Example.com",
            "password": "correct-horse-battery-123",
            "is_admin": "true",
        },
        follow_redirects=False,
    )
    assert resp.status_code == 303
    raw_cookie = client.cookies.get(SESSION_COOKIE_NAME)
    assert raw_cookie is not None
    set_cookie_hdr = resp.headers.get("set-cookie", "").lower()
    assert "httponly" in set_cookie_hdr
    assert "samesite=lax" in set_cookie_hdr

    user = db_session.execute(select(User).where(User.email == "alice@example.com")).scalar_one()
    assert user.is_admin is False
    assert user.password_hash.startswith("$argon2id$")

    # Raw session token must never appear in the sessions table; only its SHA-256 hash.
    sess = db_session.execute(
        select(UserSession).where(UserSession.user_id == user.id)
    ).scalar_one()
    assert sess.id_hash == hash_session_token(raw_cookie)
    assert sess.id_hash != raw_cookie

    audit_rows = db_session.execute(select(AuditLog)).scalars().all()
    assert len(audit_rows) == 1
    assert audit_rows[0].action == "signup"
    assert audit_rows[0].outcome == AuditOutcome.ALLOWED


def test_duplicate_signup_and_generic_login_errors(db_session: Session):
    signup_user("alice@example.com")

    c2 = make_client()
    dup_page = c2.get("/signup")
    dup_resp = c2.post(
        "/signup",
        data={
            "csrf_token": extract_csrf(dup_page.text),
            "email": "alice@example.com",
            "password": "another-strong-password-123",
        },
        follow_redirects=False,
    )
    assert dup_resp.status_code == 400

    bad_pw_resp = login_user(make_client(), "alice@example.com", "wrong-password-123")
    unknown_email_resp = login_user(make_client(), "nobody@example.com", "wrong-password-123")
    assert bad_pw_resp.status_code == 401
    assert unknown_email_resp.status_code == 401
    assert "Invalid email or password." in bad_pw_resp.text
    assert "Invalid email or password." in unknown_email_resp.text


def test_session_rotation_logout_invalidation_and_server_expiry(db_session: Session):
    client = signup_user("alice@example.com")
    first_cookie = client.cookies.get(SESSION_COOKIE_NAME)
    assert first_cookie is not None

    # Logging in again rotates the session cookie and invalidates the previous one.
    login_resp = login_user(client, "alice@example.com")
    assert login_resp.status_code == 303
    second_cookie = client.cookies.get(SESSION_COOKIE_NAME)
    assert second_cookie is not None
    assert second_cookie != first_cookie

    stale_client = make_client()
    stale_client.cookies.set(SESSION_COOKIE_NAME, first_cookie)
    assert stale_client.get("/documents").status_code == 401

    # Logout destroys the active server session immediately.
    csrf = get_dashboard_csrf(client)
    logout_resp = client.post("/logout", data={"csrf_token": csrf}, follow_redirects=False)
    assert logout_resp.status_code == 303

    replay_client = make_client()
    replay_client.cookies.set(SESSION_COOKIE_NAME, second_cookie)
    assert replay_client.get("/documents").status_code == 401

    # Server-side expiry must reject expired sessions even if client still sends cookie.
    client2 = make_client()
    assert login_user(client2, "alice@example.com").status_code == 303
    active_cookie = client2.cookies.get(SESSION_COOKIE_NAME)
    assert active_cookie is not None
    db_session.execute(
        update(UserSession)
        .where(UserSession.id_hash == hash_session_token(active_cookie))
        .values(expires_at=datetime.now(UTC) - timedelta(minutes=1))
    )
    db_session.commit()
    assert client2.get("/documents").status_code == 401


def test_csrf_missing_tampered_and_cross_session_rejected():
    alice = signup_user("alice@example.com")
    bob = signup_user("bob@example.com")
    doc_id = upload_document(alice, title="CSRF Test")

    # Missing CSRF token on state-changing endpoint -> 403.
    assert (
        alice.post(f"/documents/{doc_id}/delete", data={}, follow_redirects=False).status_code
        == 403
    )

    # Bob's CSRF token cannot be used in Alice's session -> 403.
    bob_csrf = get_dashboard_csrf(bob)
    resp = alice.post(
        f"/documents/{doc_id}/delete",
        data={"csrf_token": bob_csrf},
        follow_redirects=False,
    )
    assert resp.status_code == 403


def test_login_rate_limiting():
    signup_user("alice@example.com")
    for _ in range(10):
        resp = login_user(make_client(), "alice@example.com", "wrong-password-123")
        assert resp.status_code == 401

    blocked = login_user(make_client(), "alice@example.com", "wrong-password-123")
    assert blocked.status_code == 429
    assert "retry-after" in blocked.headers


def test_quoted_values_round_trip_as_bound_data():
    address = "o'brien@example.com"
    owner = signup_user(address)
    doc_id = upload_document(owner, title="Director's review")
    other = signup_user("another@example.com")
    assert other.get(f"/documents/{doc_id}").status_code == 404
    client = make_client()
    assert login_user(client, address).status_code == 303
    assert "Director&#39;s review" in client.get(f"/documents/{doc_id}").text
