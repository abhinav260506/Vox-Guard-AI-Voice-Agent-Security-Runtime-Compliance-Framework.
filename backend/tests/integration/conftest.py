"""Fixtures for integration tests.

These tests need the PostgreSQL container from deployment/docker-compose.yml and the settings written by
scripts/bootstrap_local.py. When the database is unreachable they FAIL. They never skip, so a missing database
cannot pass unnoticed. Migration tests refuse to run against any database whose name does not end in `_test`.
"""

from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from pydantic import SecretStr, ValidationError
from pydantic_settings import BaseSettings, SettingsConfigDict
from redis.asyncio import Redis
from sqlalchemy import make_url
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from app.core.config import ENV_FILE, Environment, Settings
from app.database.session import build_engine
from tests.integration.api_support import (
    RegisteredAgent,
    delete_agent_rows,
    http_client,
    register_agent,
    running_app,
)
from tests.support import base_values

BACKEND_DIR = Path(__file__).resolve().parents[2]
ALEMBIC_INI = BACKEND_DIR / "alembic.ini"


class IntegrationDatabaseSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="VOXGUARD_",
        env_file=ENV_FILE,
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    test_database_url: SecretStr
    test_migration_database_url: SecretStr


@pytest.fixture(scope="session")
def integration_db() -> IntegrationDatabaseSettings:
    try:
        settings = IntegrationDatabaseSettings()
    except ValidationError:
        pytest.fail(
            "VOXGUARD_TEST_DATABASE_URL and VOXGUARD_TEST_MIGRATION_DATABASE_URL are not set. "
            "Run scripts/bootstrap_local.py and start the containers first."
        )
    for url in (settings.test_database_url, settings.test_migration_database_url):
        database = make_url(url.get_secret_value()).database or ""
        if not database.endswith("_test"):
            pytest.fail("integration tests refuse to use a database whose name does not end in _test")
    return settings


def run_alembic(*args: str, migration_url: str) -> subprocess.CompletedProcess[str]:
    """Run the real Alembic command line as the owner role. Arguments are fixed; no shell is used."""
    env = {**os.environ, "VOXGUARD_MIGRATION_DATABASE_URL": migration_url}
    return subprocess.run(  # noqa: S603  (fixed argument list, no shell)
        [sys.executable, "-m", "alembic", "-c", str(ALEMBIC_INI), *args],
        cwd=BACKEND_DIR,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
    )


@pytest.fixture(scope="session")
def migrated_test_database(integration_db: IntegrationDatabaseSettings) -> None:
    result = run_alembic(
        "upgrade",
        "head",
        migration_url=integration_db.test_migration_database_url.get_secret_value(),
    )
    if result.returncode != 0:
        pytest.fail(f"alembic upgrade head failed:\n{result.stderr}")


@pytest.fixture
async def app_engine(
    integration_db: IntegrationDatabaseSettings, migrated_test_database: None
) -> AsyncIterator[AsyncEngine]:
    """Engine for the application role (voxguard_app), the same role the API uses."""
    engine = build_engine(integration_db.test_database_url.get_secret_value(), null_pool=True)
    yield engine
    await engine.dispose()


@pytest.fixture
async def owner_engine(
    integration_db: IntegrationDatabaseSettings, migrated_test_database: None
) -> AsyncIterator[AsyncEngine]:
    """Engine for the owner role (voxguard). Used only to prove that the trigger holds against the owner."""
    engine = build_engine(integration_db.test_migration_database_url.get_secret_value(), null_pool=True)
    yield engine
    await engine.dispose()


@pytest.fixture
async def db(app_engine: AsyncEngine) -> AsyncIterator[AsyncConnection]:
    """A connection in a transaction that is always rolled back, so a test leaves no rows behind."""
    async with app_engine.connect() as connection:
        transaction = await connection.begin()
        try:
            yield connection
        finally:
            await transaction.rollback()


@pytest.fixture
async def owner_db(owner_engine: AsyncEngine) -> AsyncIterator[AsyncConnection]:
    async with owner_engine.connect() as connection:
        transaction = await connection.begin()
        try:
            yield connection
        finally:
            await transaction.rollback()


class IntegrationRedisSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="VOXGUARD_",
        env_file=ENV_FILE,
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    redis_url: SecretStr


@pytest.fixture(scope="session")
def integration_redis() -> IntegrationRedisSettings:
    try:
        return IntegrationRedisSettings()
    except ValidationError:
        pytest.fail(
            "VOXGUARD_REDIS_URL is not set. Run scripts/bootstrap_local.py and start the containers first."
        )


@pytest.fixture
async def redis_client(integration_redis: IntegrationRedisSettings) -> AsyncIterator[Redis]:
    """The Redis container. The test fails, rather than skips, when Redis cannot be reached."""
    client = Redis.from_url(
        integration_redis.redis_url.get_secret_value(), socket_connect_timeout=2, socket_timeout=2
    )
    try:
        await client.ping()
    except Exception:
        await client.aclose()
        pytest.fail("Redis is unreachable. Start the containers from deployment/docker-compose.yml first.")
    yield client
    await client.aclose()


@pytest.fixture
def api_settings_factory(
    integration_db: IntegrationDatabaseSettings, integration_redis: IntegrationRedisSettings
) -> Callable[..., Settings]:
    """Test-environment settings for the test database and Redis container. Keyword overrides win."""

    def build(**overrides: Any) -> Settings:
        values = {
            **base_values(),
            "env": Environment.TEST,
            "database_url": integration_db.test_database_url.get_secret_value(),
            "redis_url": integration_redis.redis_url.get_secret_value(),
            **overrides,
        }
        return Settings(_env_file=None, **values)  # type: ignore[call-arg]

    return build


@pytest.fixture
async def api_app(
    api_settings_factory: Callable[..., Settings],
    redis_client: Redis,
    migrated_test_database: None,
) -> AsyncIterator[FastAPI]:
    async with running_app(api_settings_factory()) as app:
        yield app


@pytest.fixture
async def client(api_app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    async with http_client(api_app) as client:
        yield client


@pytest.fixture
async def agent_cleanup(owner_engine: AsyncEngine) -> AsyncIterator[list[int]]:
    """Agent IDs a test created. Their sessions, messages and rows are removed afterwards."""
    agent_ids: list[int] = []
    yield agent_ids
    await delete_agent_rows(owner_engine, agent_ids)


@pytest.fixture
async def agent(api_app: FastAPI, agent_cleanup: list[int]) -> RegisteredAgent:
    return await register_agent(api_app, agent_cleanup=agent_cleanup)
