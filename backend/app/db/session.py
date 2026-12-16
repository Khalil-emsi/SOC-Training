"""Database engine and session factory: PostgreSQL, or SQLite for development and tests."""

from __future__ import annotations

from typing import Any

from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.orm import Session, sessionmaker

from app.db.models import Base

SessionFactory = sessionmaker[Session]


def make_session_factory(url: str) -> SessionFactory:
    engine = create_engine(url, pool_pre_ping=True, pool_size=10, max_overflow=20)
    if engine.dialect.name == "sqlite":
        event.listen(engine, "connect", _configure_sqlite)
    return sessionmaker(engine, expire_on_commit=False)


def create_tables(sessions: SessionFactory) -> None:
    """Create what is missing, down to single columns, so that an update keeps a running game.

    That is the only migration: a new column has to be nullable, as older rows leave it empty.
    """
    with sessions.begin() as session:
        connection = session.connection()
        Base.metadata.create_all(connection)
        for table in Base.metadata.sorted_tables:
            existing = {c["name"] for c in inspect(connection).get_columns(table.name)}
            for column in table.columns:
                if column.name not in existing:
                    kind = column.type.compile(connection.dialect)
                    session.execute(
                        text(f'ALTER TABLE {table.name} ADD COLUMN "{column.name}" {kind}')
                    )


def _configure_sqlite(connection: Any, _record: object) -> None:
    cursor = connection.cursor()
    cursor.execute("PRAGMA journal_mode=WAL")  # the API reads while the worker writes
    cursor.execute("PRAGMA busy_timeout=5000")
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()
