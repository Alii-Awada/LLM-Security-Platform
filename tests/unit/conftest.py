import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.pool import StaticPool

from backend.core.db import Base, build_engine
from backend.core.models import orm  # noqa: F401 - registers all mapped classes


@pytest_asyncio.fixture
async def db_session():
    """A fresh in-memory SQLite database per test, with foreign keys enforced."""
    engine = build_engine("sqlite+aiosqlite:///:memory:", poolclass=StaticPool)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()
