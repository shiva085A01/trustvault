"""Unit tests for password hashing, session token hashing, CSRF, and rate limiting."""

from datetime import datetime, timedelta, timezone

from fastapi import Request

from app.auth.csrf import generate_csrf_token, verify_csrf_token
from app.auth.passwords import (
    hash_password,
    validate_password_policy,
    verify_dummy_password,
    verify_password,
)
from app.auth.rate_limit import SlidingWindowRateLimiter
from app.auth.sessions import generate_session_token, hash_session_token
from app.web import client_ip_from_request, templates


def test_client_address_comes_from_asgi_server():
    request = Request(
        {
            "type": "http",
            "client": ("127.0.0.1", 10001),
            "headers": [(b"x-forwarded-for", b"192.0.2.5")],
        }
    )
    assert client_ip_from_request(request) == "127.0.0.1"


def test_displayed_audit_timestamp_is_utc():
    recorded = datetime(2026, 12, 7, 10, 30, tzinfo=timezone(timedelta(hours=5, minutes=30)))
    assert templates.env.filters["utc_time"](recorded) == "2026-12-07 05:00:00"


def test_password_policy_rejects_short_or_huge_passwords():
    assert validate_password_policy("short123") is not None
    assert validate_password_policy("x" * 129) is not None
    assert validate_password_policy("correct-horse-battery-staple") is None


def test_argon2id_hash_and_verify():
    pw = "correct-horse-battery-staple"
    hashed = hash_password(pw)
    assert hashed.startswith("$argon2id$")
    assert verify_password(hashed, pw) is True
    assert verify_password(hashed, "wrong-password") is False
    # Constant-time dummy check for non-existent emails must always return False.
    assert verify_dummy_password("anything-at-all") is False


def test_session_token_is_random_and_only_hash_stored():
    t1 = generate_session_token()
    t2 = generate_session_token()
    assert t1 != t2
    assert len(t1) >= 43  # 256 bits base64url is 43 chars
    h1 = hash_session_token(t1)
    assert len(h1) == 64
    assert h1 != t1
    assert h1 == hash_session_token(t1)


def test_csrf_token_binds_to_scope_and_rejects_tampering():
    secret = "test-secret-key-at-least-32-bytes-long"
    token = generate_csrf_token(secret, "session-hash-A")
    assert verify_csrf_token(secret, "session-hash-A", token) is True
    assert verify_csrf_token(secret, "session-hash-B", token) is False
    assert verify_csrf_token(secret, "session-hash-A", token + "x") is False
    assert verify_csrf_token(secret, "session-hash-A", "") is False
    assert verify_csrf_token(secret, "session-hash-A", "nonce.é") is False


def test_rate_limiter_blocks_after_limit():
    now = 1000.0
    limiter = SlidingWindowRateLimiter(clock=lambda: now)
    for _ in range(3):
        allowed, _ = limiter.check_and_record("login:1.2.3.4", max_attempts=3, window_seconds=60)
        assert allowed is True
    allowed, retry_after = limiter.check_and_record(
        "login:1.2.3.4", max_attempts=3, window_seconds=60
    )
    assert allowed is False
    assert retry_after > 0

    now = 1061.0
    allowed, _ = limiter.check_and_record("login:1.2.3.4", max_attempts=3, window_seconds=60)
    assert allowed is True
