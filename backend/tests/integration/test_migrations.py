"""Migration tests. They run the real Alembic command line as the owner role, against the _test database."""

from __future__ import annotations

import asyncio

from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import NullPool

from tests.integration.conftest import IntegrationDatabaseSettings, run_alembic
from tests.schema import DOCUMENTED_TABLES

TABLE_LIST_SQL = """
SELECT table_name
FROM information_schema.tables
WHERE table_schema = 'public' AND table_name <> 'alembic_version'
"""


async def _application_tables(url: str) -> set[str]:
    engine = create_async_engine(url, poolclass=NullPool)
    try:
        async with engine.connect() as connection:
            result = await connection.execute(text(TABLE_LIST_SQL))
            return {row[0] for row in result}
    finally:
        await engine.dispose()


def _alembic(integration_db: IntegrationDatabaseSettings, *args: str) -> str:
    result = run_alembic(
        *args,
        migration_url=integration_db.test_migration_database_url.get_secret_value(),
    )
    assert result.returncode == 0, f"alembic {' '.join(args)} failed:\n{result.stderr}"
    return result.stdout + result.stderr


def test_upgrade_downgrade_upgrade_round_trip(
    integration_db: IntegrationDatabaseSettings, migrated_test_database: None
) -> None:
    url = integration_db.test_migration_database_url.get_secret_value()

    _alembic(integration_db, "downgrade", "base")
    assert asyncio.run(_application_tables(url)) == set(), "downgrade base must remove every table"

    _alembic(integration_db, "upgrade", "head")
    assert asyncio.run(_application_tables(url)) == set(DOCUMENTED_TABLES)

    _alembic(integration_db, "downgrade", "base")
    _alembic(integration_db, "upgrade", "head")
    assert asyncio.run(_application_tables(url)) == set(DOCUMENTED_TABLES)


def test_models_match_the_migrated_schema(
    integration_db: IntegrationDatabaseSettings, migrated_test_database: None
) -> None:
    output = _alembic(integration_db, "check")
    assert "No new upgrade operations detected" in output, output
