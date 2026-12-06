"""Readiness endpoint: 200 against the real database, and 503 with no detail when the database
is unreachable."""

from __future__ import annotations

import secrets

import httpx

from app.api.app_factory import create_app
from tests.integration.conftest import IntegrationDatabaseSettings


async def test_ready_reports_the_database_as_ok(
    settings_factory,
    integration_db: IntegrationDatabaseSettings,
    migrated_test_database: None,
) -> None:
    app = create_app(settings_factory(database_url=integration_db.test_database_url.get_secret_value()))
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            response = await client.get("/health/ready")
    finally:
        await app.state.engine.dispose()

    assert response.status_code == 200
    assert response.json() == {"status": "ready", "checks": {"database": "ok"}}


async def test_ready_returns_503_without_detail_when_the_database_is_unreachable(settings_factory) -> None:
    # Port 1 refuses connections at once. The password marker must never appear in the response.
    marker = secrets.token_urlsafe(16)
    url = f"postgresql+asyncpg://voxguard_app:{marker}@127.0.0.1:1/voxguard_test"
    app = create_app(settings_factory(database_url=url))
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            response = await client.get("/health/ready")
    finally:
        await app.state.engine.dispose()

    assert response.status_code == 503
    assert response.json() == {"status": "not_ready", "checks": {"database": "unavailable"}}
    assert marker not in response.text
