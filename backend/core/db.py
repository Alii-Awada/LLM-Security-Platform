"""Async SQLAlchemy engine/session setup.

PostgreSQL is the production target; SQLite (via aiosqlite) is explicitly
allowed for local development and unit tests (see the update spec's test
plan). Both are async drivers so the same session type serves the API,
the worker, and tests without a sync/async split.
"""
from __future__ import annotations

import os
import uuid
from datetime import datetime, timezone
from functools import lru_cache
from typing import AsyncIterator

from sqlalchemy import DateTime, event, func
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

DEFAULT_DATABASE_URL = "sqlite+aiosqlite:///./redteam.db"


def database_url() -> str:
    return os.environ.get("DATABASE_URL", DEFAULT_DATABASE_URL)


def build_engine(url: str, **engine_kwargs) -> AsyncEngine:
    """Construct an engine for `url`, wiring up SQLite-specific behavior
    (FK enforcement, cross-task connection reuse). Exposed separately from
    `get_engine()` so tests can build an isolated engine (e.g. an in-memory
    SQLite DB on a StaticPool) without touching the process-wide cached one.
    """
    is_sqlite = url.startswith("sqlite")
    connect_args = {"check_same_thread": False} if is_sqlite else {}
    engine = create_async_engine(url, connect_args=connect_args, pool_pre_ping=not is_sqlite, **engine_kwargs)
    if is_sqlite:
        # SQLite disables foreign-key enforcement by default; our workspace
        # isolation and evidence-link constraints depend on it being on.
        @event.listens_for(engine.sync_engine, "connect")
        def _enable_sqlite_fk(dbapi_connection, _record):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()
    return engine


@lru_cache
def get_engine() -> AsyncEngine:
    return build_engine(database_url())


def get_sessionmaker() -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(get_engine(), expire_on_commit=False)


async def get_session() -> AsyncIterator[AsyncSession]:
    """FastAPI dependency: one session per request, committed/rolled back around it."""
    async with get_sessionmaker()() as session:
        yield session


class Base(DeclarativeBase):
    pass


class UUIDPrimaryKeyMixin:
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(),
                                                 onupdate=lambda: datetime.now(timezone.utc))
