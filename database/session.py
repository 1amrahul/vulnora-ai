"""Database engine, session factory and schema bootstrap."""

from __future__ import annotations

import logging
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from sqlalchemy import create_engine, event, inspect
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.config import get_settings
from database.models import Base

logger = logging.getLogger(__name__)

_settings = get_settings()

connect_args = {"check_same_thread": False} if _settings.database_url.startswith("sqlite") else {}
engine: Engine = create_engine(_settings.database_url, connect_args=connect_args, future=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False, class_=Session)


@event.listens_for(engine, "connect")
def _enable_sqlite_foreign_keys(dbapi_connection, _record):  # pragma: no cover - driver hook
    if _settings.database_url.startswith("sqlite"):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


def _run_migrations() -> None:
    """Run Alembic upgrades to head against the configured database URL."""
    from alembic import command
    from alembic.config import Config

    ini_path = Path(__file__).resolve().parent.parent / "alembic.ini"
    cfg = Config(str(ini_path))
    cfg.set_main_option("script_location", str(ini_path.parent / "database" / "migrations"))
    cfg.set_main_option("sqlalchemy.url", _settings.database_url)
    command.upgrade(cfg, "head")


def _add_missing_columns() -> None:
    """Add columns that exist in the models but not yet in the database.

    This keeps an old local database working without a migration run. It
    only adds missing columns; it never drops or renames anything.
    """
    inspector = inspect(engine)
    existing_tables = set(inspector.get_table_names())
    for table_name, table in Base.metadata.tables.items():
        if table_name not in existing_tables:
            continue
        existing_cols = {c["name"] for c in inspector.get_columns(table_name)}
        missing = [c for c in table.columns if c.name not in existing_cols]
        if not missing:
            continue
        from sqlalchemy import text

        with engine.begin() as conn:
            for column in missing:
                ddl_type = column.type.compile(engine.dialect)
                conn.execute(
                    text(f'ALTER TABLE "{table_name}" ADD COLUMN "{column.name}" {ddl_type}')
                )
                logger.info("added missing column %s.%s", table_name, column.name)


def init_db() -> None:
    """Create tables, or run Alembic migrations when configured."""
    if _settings.run_migrations_on_startup:
        _run_migrations()
        Base.metadata.create_all(bind=engine)
        return
    Base.metadata.create_all(bind=engine)
    _add_missing_columns()


@contextmanager
def session_scope() -> Iterator[Session]:
    session = SessionLocal()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def get_session() -> Iterator[Session]:
    """FastAPI dependency."""
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()
