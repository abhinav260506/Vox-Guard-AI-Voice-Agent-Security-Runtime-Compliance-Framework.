"""Async database engine and session factory.

The API connects as the least-privileged application role (voxguard_app). Schema changes run as the owner role
through Alembic (backend/migrations/env.py). The application role has no privilege to alter the schema or to
change audit rows.
"""

from __future__ import annotations

from collections.abc import AsyncIterator

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

CONNECT_TIMEOUT_SECONDS = 5
STATEMENT_TIMEOUT_MS = 10_000
POOL_SIZE = 5
POOL_MAX_OVERFLOW = 5


def build_engine(database_url: str, *, null_pool: bool = False) -> AsyncEngine:
    """Create an async engine. No connection is opened until the first query.

    `null_pool` is used in the test environment: each connection closes with its session, so no connection is
    shared between event loops.
    """
    connect_args = {
        "timeout": CONNECT_TIMEOUT_SECONDS,
        "server_settings": {
            "application_name": "voxguard-backend",
            "statement_timeout": str(STATEMENT_TIMEOUT_MS),
        },
    }
    if null_pool:
        return create_async_engine(
            database_url, poolclass=NullPool, pool_pre_ping=True, connect_args=connect_args
        )
    return create_async_engine(
        database_url,
        pool_size=POOL_SIZE,
        max_overflow=POOL_MAX_OVERFLOW,
        pool_timeout=CONNECT_TIMEOUT_SECONDS,
        pool_pre_ping=True,
        connect_args=connect_args,
    )


def build_session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(engine, expire_on_commit=False)


async def get_session(request: Request) -> AsyncIterator[AsyncSession]:
    """FastAPI dependency. A route that needs the database declares it; the session closes afterwards."""
    factory: async_sessionmaker[AsyncSession] = request.app.state.session_factory
    async with factory() as session:
        yield session
