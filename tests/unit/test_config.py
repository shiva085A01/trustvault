"""Tests for environment configuration and production safety guards."""

import pytest

from app.config import clear_settings_cache, get_settings, normalize_database_url


def test_normalize_database_url():
    assert normalize_database_url("postgres://u:p@h/db") == "postgresql+psycopg://u:p@h/db"
    assert normalize_database_url("postgresql://u:p@h/db") == "postgresql+psycopg://u:p@h/db"
    assert (
        normalize_database_url("postgresql+psycopg://u:p@h/db") == "postgresql+psycopg://u:p@h/db"
    )


def test_production_requires_strong_secret_key(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("SECRET_KEY", "too-short")
    clear_settings_cache()
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        get_settings()

    monkeypatch.setenv("SECRET_KEY", "replace-with-32-plus-bytes-random-hex")
    clear_settings_cache()
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        get_settings()

    monkeypatch.setenv("SECRET_KEY", "a" * 32)
    monkeypatch.delenv("COOKIE_SECURE", raising=False)
    clear_settings_cache()
    settings = get_settings()
    assert settings.cookie_secure is True
    clear_settings_cache()


def test_direct_database_url_prefers_unpooled_for_migrations(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.delenv("APP_DATABASE_URL", raising=False)
    monkeypatch.setenv("DATABASE_URL", "postgresql://user:pass@ep-pooler.neon.tech/neondb")
    monkeypatch.setenv("DATABASE_URL_UNPOOLED", "postgresql://user:pass@ep-direct.neon.tech/neondb")
    clear_settings_cache()
    settings = get_settings()
    assert settings.app_database_url == "postgresql+psycopg://user:pass@ep-pooler.neon.tech/neondb"
    assert (
        settings.direct_database_url == "postgresql+psycopg://user:pass@ep-direct.neon.tech/neondb"
    )
    clear_settings_cache()
