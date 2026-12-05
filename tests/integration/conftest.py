"""PostgreSQL-backed integration fixtures (never mocks Postgres triggers or authz)."""

from collections.abc import Generator
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.auth.rate_limit import auth_rate_limiter
from app.config import clear_settings_cache, get_settings
from app.db import configure_database, get_engine, get_session_factory, reset_database_state
from app.main import app


@pytest.fixture(scope="session")
def test_db_url() -> Generator[str, None, None]:
    clear_settings_cache()
    settings = get_settings()
    if settings.app_env == "production":
        pytest.fail("Refusing to run integration tests with APP_ENV=production.")
    if not settings.test_database_url:
        pytest.fail(
            "TEST_DATABASE_URL is not set. Configure a PostgreSQL test DB in .env or env vars "
            "(for pure unit tests without DB, run: pytest tests/unit)."
        )

    alembic_ini = Path(__file__).resolve().parents[2] / "alembic.ini"
    alembic_cfg = Config(str(alembic_ini))
    alembic_cfg.set_main_option("sqlalchemy.url", settings.test_database_url)
    command.upgrade(alembic_cfg, "head")

    configure_database(settings.test_database_url)
    yield settings.test_database_url
    reset_database_state()
    clear_settings_cache()


@pytest.fixture(autouse=True)
def clean_db(test_db_url: str) -> Generator[None, None, None]:
    auth_rate_limiter.reset()
    engine = get_engine()
    with engine.begin() as conn:
        # Temporarily bypass the append-only trigger only during test isolation cleanup.
        conn.execute(text("ALTER TABLE audit_log DISABLE TRIGGER audit_log_immutable_trg;"))
        try:
            conn.execute(
                text(
                    "TRUNCATE TABLE audit_log, shares, documents, sessions, users "
                    "RESTART IDENTITY CASCADE;"
                )
            )
        finally:
            conn.execute(text("ALTER TABLE audit_log ENABLE TRIGGER audit_log_immutable_trg;"))
    yield


@pytest.fixture()
def db_session(test_db_url: str) -> Generator[Session, None, None]:
    factory = get_session_factory()
    with factory() as session:
        yield session


@pytest.fixture()
def client(test_db_url: str) -> TestClient:
    return TestClient(app)
