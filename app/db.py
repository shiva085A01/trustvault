"""SQLAlchemy 2.0 engine and session management."""

from collections.abc import Generator

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import get_settings


class Base(DeclarativeBase):
    """Shared declarative base for all TrustVault ORM models."""


_engine: Engine | None = None
_session_factory: sessionmaker[Session] | None = None


def configure_database(database_url: str) -> tuple[Engine, sessionmaker[Session]]:
    """Create and bind the SQLAlchemy engine and session factory."""
    global _engine, _session_factory
    if not database_url:
        raise RuntimeError(
            "DATABASE_URL is not configured. Copy .env.example to .env and set a Postgres URL."
        )
    if _engine is not None:
        _engine.dispose()
    _engine = create_engine(
        database_url,
        pool_pre_ping=True,
        pool_recycle=300,
        future=True,
    )
    _session_factory = sessionmaker(bind=_engine, autoflush=False, expire_on_commit=False)
    return _engine, _session_factory


def get_engine() -> Engine:
    """Return the configured engine, initializing lazily from settings on first use."""
    if _engine is None:
        settings = get_settings()
        configure_database(settings.app_database_url)
    assert _engine is not None
    return _engine


def get_session_factory() -> sessionmaker[Session]:
    """Return the configured session factory."""
    if _session_factory is None:
        get_engine()
    assert _session_factory is not None
    return _session_factory


def reset_database_state() -> None:
    """Dispose the active engine (used in tests when switching databases)."""
    global _engine, _session_factory
    if _engine is not None:
        _engine.dispose()
    _engine = None
    _session_factory = None


def get_db() -> Generator[Session, None, None]:
    """Function-scoped sessions release their locks before the response and rejection audit."""
    session_factory = get_session_factory()
    db = session_factory()
    try:
        yield db
    finally:
        db.close()
