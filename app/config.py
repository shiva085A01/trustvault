"""Environment-based application settings.

Reads configuration from environment variables (and `.env` in local development).
Refuses to start in production if SECRET_KEY is missing, weak, or left at placeholder.
"""

import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from dotenv import load_dotenv

_ROOT_DIR = Path(__file__).resolve().parent.parent
# Load Neon CLI `.env.local` first, then `.env` fallback, without overriding shell/CI env vars.
load_dotenv(_ROOT_DIR / ".env.local", override=False)
load_dotenv(_ROOT_DIR / ".env", override=False)

_PLACEHOLDER_SECRET = "replace-with-32-plus-bytes-random-hex"  # noqa: S105
_DEV_FALLBACK_SECRET = "dev-only-insecure-secret-do-not-use-in-production-32b"  # noqa: S105


def normalize_database_url(url: str) -> str:
    """Ensure SQLAlchemy uses the installed psycopg3 driver for Postgres URLs."""
    if url.startswith("postgres://"):
        return "postgresql+psycopg://" + url[len("postgres://") :]
    if url.startswith("postgresql://"):
        return "postgresql+psycopg://" + url[len("postgresql://") :]
    return url


@dataclass(frozen=True)
class Settings:
    app_env: str
    secret_key: str
    database_url: str
    direct_database_url: str
    app_database_url: str
    test_database_url: str
    session_ttl_hours: int
    max_upload_bytes: int
    cookie_secure: bool
    login_rate_limit_max: int
    login_rate_limit_window_seconds: int
    signup_rate_limit_max: int
    signup_rate_limit_window_seconds: int


def _parse_bool(raw: str | None, default: bool) -> bool:
    if raw is None or raw == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Load and validate settings once per process (clearable in tests)."""
    app_env = os.getenv("APP_ENV", "development").strip().lower()

    secret_key = os.getenv("SECRET_KEY", "").strip()
    if app_env == "production":
        if not secret_key or secret_key == _PLACEHOLDER_SECRET or len(secret_key) < 32:
            raise RuntimeError(
                "SECRET_KEY must be set to at least 32 random characters in production."
            )
    elif not secret_key or secret_key == _PLACEHOLDER_SECRET:
        secret_key = _DEV_FALLBACK_SECRET

    raw_db_url = os.getenv("DATABASE_URL", "").strip()
    database_url = normalize_database_url(raw_db_url) if raw_db_url else ""

    # Neon recommends direct (non-pooled) connections for Alembic schema migrations.
    raw_direct_url = os.getenv("DATABASE_URL_UNPOOLED", "").strip()
    direct_database_url = normalize_database_url(raw_direct_url) if raw_direct_url else database_url

    raw_app_db_url = os.getenv("APP_DATABASE_URL", "").strip()
    app_database_url = normalize_database_url(raw_app_db_url) if raw_app_db_url else database_url

    raw_test_db_url = os.getenv("TEST_DATABASE_URL", "").strip()
    test_database_url = normalize_database_url(raw_test_db_url) if raw_test_db_url else ""

    cookie_secure = _parse_bool(os.getenv("COOKIE_SECURE"), default=(app_env == "production"))

    return Settings(
        app_env=app_env,
        secret_key=secret_key,
        database_url=database_url,
        direct_database_url=direct_database_url,
        app_database_url=app_database_url,
        test_database_url=test_database_url,
        session_ttl_hours=int(os.getenv("SESSION_TTL_HOURS", "24")),
        max_upload_bytes=int(os.getenv("MAX_UPLOAD_BYTES", str(10 * 1024 * 1024))),
        cookie_secure=cookie_secure,
        login_rate_limit_max=int(os.getenv("LOGIN_RATE_LIMIT_MAX", "10")),
        login_rate_limit_window_seconds=int(os.getenv("LOGIN_RATE_LIMIT_WINDOW_SECONDS", "300")),
        signup_rate_limit_max=int(os.getenv("SIGNUP_RATE_LIMIT_MAX", "10")),
        signup_rate_limit_window_seconds=int(os.getenv("SIGNUP_RATE_LIMIT_WINDOW_SECONDS", "300")),
    )


def clear_settings_cache() -> None:
    """Reset cached settings (used by tests after modifying env vars)."""
    get_settings.cache_clear()
