"""Helpers for the HTTP integration tests.

They provide a running application, a client, and agents registered through the service layer. Agents are
created with the same service functions the operator CLI uses. Each row a test creates is recorded and
removed afterwards by the owner role, so cleanup does not depend on the application role's grants.
"""


from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from uuid import uuid4

import httpx
from fastapi import FastAPI
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from app.api.app_factory import create_app
from app.core.config import Settings
from app.services import agents as agent_service


@dataclass(frozen=True)
class RegisteredAgent:
    id: int
    agent_key: str
    api_key: str

    @property
    def headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.api_key}"}


@asynccontextmanager
async def running_app(settings: Settings) -> AsyncIterator[FastAPI]:
    """The application with its lifespan running, so the engine and the Redis client are opened and closed."""
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        yield app


@asynccontextmanager
async def http_client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield client


def hmac_key_of(app: FastAPI) -> bytes:
    return app.state.settings.hmac_key_credentials.get_secret_value().encode("utf-8")


async def register_agent(
    app: FastAPI, *, agent_cleanup: list[int], channel: str = "TEXT", strictness: str = "STANDARD"
) -> RegisteredAgent:
    agent_key = f"test-{uuid4().hex[:12]}"
    async with app.state.session_factory() as session:
        agent, api_key = await agent_service.create_agent(
            session,
            agent_key=agent_key,
            name="Integration test agent",
            channel=channel,
            strictness=strictness,
            hmac_key=hmac_key_of(app),
        )
        await session.commit()
    agent_cleanup.append(agent.id)
    return RegisteredAgent(id=agent.id, agent_key=agent_key, api_key=api_key)


async def disable_agent(app: FastAPI, agent_key: str) -> None:
    async with app.state.session_factory() as session:
        await agent_service.disable_agent(session, agent_key=agent_key)
        await session.commit()


async def rotate_key(app: FastAPI, agent_key: str) -> str:
    async with app.state.session_factory() as session:
        new_key = await agent_service.rotate_api_key(
            session, agent_key=agent_key, hmac_key=hmac_key_of(app)
        )
        await session.commit()
    return new_key


async def delete_agent_rows(engine: AsyncEngine, agent_ids: list[int]) -> None:
    """Remove the rows a test created, children first. Runs as the owner role."""
    if not agent_ids:
        return
    params = {"ids": agent_ids}
    async with engine.begin() as connection:
        # Incidents keep a SET NULL reference to sessions and agents, so they are removed explicitly.
        await connection.execute(
            text("DELETE FROM security_incidents WHERE agent_id = ANY(CAST(:ids AS bigint[]))"), params
        )
        await connection.execute(
            text(
                "DELETE FROM conversation_messages WHERE session_id IN ("
                "SELECT id FROM conversation_sessions WHERE agent_id = ANY(CAST(:ids AS bigint[])))"
            ),
            params,
        )
        await connection.execute(
            text("DELETE FROM conversation_sessions WHERE agent_id = ANY(CAST(:ids AS bigint[]))"),
            params,
        )
        await connection.execute(
            text("DELETE FROM voice_agents WHERE id = ANY(CAST(:ids AS bigint[]))"),
            params,
        )
