"""PostgreSQL-backed integration fixtures (never mocks Postgres triggers or authz)."""

from collections.abc import Generator
from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session
from sqlalchemy.schema import CreateSchema, DropSchema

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

    # Each run owns its schema. No pre-existing application tables enter test cleanup.
    schema = f"tv_test_{uuid4().hex}"
    admin_engine = create_engine(settings.test_database_url)
    with admin_engine.begin() as conn:
        conn.execute(CreateSchema(schema))
    try:
        db_url = make_url(settings.test_database_url)
        options = f"{db_url.query.get('options', '')} -csearch_path={schema}".strip()
        isolated_url = db_url.update_query_dict({"options": options}).render_as_string(
            hide_password=False
        )
        alembic_ini = Path(__file__).resolve().parents[2] / "alembic.ini"
        alembic_cfg = Config(str(alembic_ini))
        alembic_cfg.set_main_option("sqlalchemy.url", isolated_url.replace("%", "%%"))
        command.upgrade(alembic_cfg, "head")
        configure_database(isolated_url)
        yield isolated_url
    finally:
        reset_database_state()
        with admin_engine.begin() as conn:
            conn.execute(DropSchema(schema, cascade=True))
        admin_engine.dispose()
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
