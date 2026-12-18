"""SQLAlchemy engine, session dependency, and deterministic schema bootstrap."""

from collections.abc import Generator

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from backend.app.config import get_settings


class Base(DeclarativeBase):
    """Base class for all ORM models."""


def _create_engine():
    url = get_settings().database_url
    connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
    return create_engine(url, connect_args=connect_args, pool_pre_ping=True)


engine = _create_engine()
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


def get_db() -> Generator[Session, None, None]:
    """Yield a request-scoped database session."""
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


def create_db() -> None:
    """Create schema, upgrade SQLite fields, and initialize append-only decisions."""
    import backend.app.models  # noqa: F401
    from backend.app.decisions.service import ensure_decision_schema
    from backend.app.exceptions.schema import ensure_exception_schema
    from backend.app.shadow.schema import ensure_shadow_schema

    Base.metadata.create_all(bind=engine)
    ensure_decision_schema(engine)
    ensure_exception_schema(engine)
    ensure_shadow_schema(engine)
    if engine.dialect.name == "sqlite":
        columns = {
            column["name"]
            for column in inspect(engine).get_columns("policy_versions")
        }
        with engine.begin() as connection:
            if "checksum" not in columns:
                connection.execute(
                    text(
                        "ALTER TABLE policy_versions "
                        "ADD COLUMN checksum VARCHAR(64) NOT NULL DEFAULT ''"
                    )
                )
            if "source_version_id" not in columns:
                connection.execute(
                    text("ALTER TABLE policy_versions ADD COLUMN source_version_id VARCHAR(36)")
                )
            connection.execute(
                text(
                    "CREATE UNIQUE INDEX IF NOT EXISTS uq_policy_versions_one_active "
                    "ON policy_versions (policy_set_id) WHERE state = 'ACTIVE'"
                )
            )
