"""Agent credentials at rest, duplicate keys and the operator CLI (TM-01, SI-01)."""

from __future__ import annotations

from uuid import uuid4

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from app.cli.agents import run as run_cli
from app.core.errors import ConflictError
from app.services import agents as agent_service
from app.services.credentials import digest_api_key
from tests.integration.api_support import hmac_key_of, http_client, register_agent, running_app


async def test_only_a_prefix_and_a_keyed_digest_are_stored(api_app, agent_cleanup, owner_engine: AsyncEngine):
    registered = await register_agent(api_app, agent_cleanup=agent_cleanup)
    async with owner_engine.connect() as connection:
        row = (
            await connection.execute(
                text("SELECT api_key_prefix, api_key_hash FROM voice_agents WHERE id = :id"),
                {"id": registered.id},
            )
        ).one()
    assert row.api_key_prefix == registered.api_key[:12]
    assert row.api_key_hash == digest_api_key(registered.api_key, hmac_key=hmac_key_of(api_app))
    assert registered.api_key not in (row.api_key_prefix, row.api_key_hash)


async def test_duplicate_agent_key_is_a_conflict(api_app, agent_cleanup):
    registered = await register_agent(api_app, agent_cleanup=agent_cleanup)
    async with api_app.state.session_factory() as session:
        with pytest.raises(ConflictError):
            await agent_service.create_agent(
                session,
                agent_key=registered.agent_key,
                name="Duplicate",
                channel="TEXT",
                hmac_key=hmac_key_of(api_app),
            )


async def test_invalid_registration_values_are_refused_before_any_write(api_app):
    async with api_app.state.session_factory() as session:
        with pytest.raises(ValueError):
            await agent_service.create_agent(
                session, agent_key="Not Valid", name="x", channel="TEXT", hmac_key=hmac_key_of(api_app)
            )
        with pytest.raises(ValueError):
            await agent_service.create_agent(
                session, agent_key="valid-key-1", name="x", channel="PHONE", hmac_key=hmac_key_of(api_app)
            )


async def test_cli_registers_rotates_and_disables_agents(
    api_settings_factory, agent_cleanup, owner_engine: AsyncEngine, capsys
):
    settings = api_settings_factory()
    agent_key = f"cli-{uuid4().hex[:10]}"

    assert await run_cli(
        ["create", "--agent-key", agent_key, "--name", "CLI agent", "--channel", "TEXT"], settings
    ) == 0
    created = capsys.readouterr()
    lines = created.out.splitlines()
    assert len(lines) == 1, "the key must be the only thing on standard output"
    api_key = lines[0]
    assert api_key.startswith("vgk_")
    assert len(api_key) == 47
    assert api_key not in created.err

    async with owner_engine.connect() as connection:
        agent_id = (
            await connection.execute(
                text("SELECT id FROM voice_agents WHERE agent_key = :key"), {"key": agent_key}
            )
        ).scalar_one()
    agent_cleanup.append(agent_id)

    # The key authenticates against the API, so the CLI and the API use the same credentials key.
    async with running_app(settings) as app, http_client(app) as client:
        headers = {"Authorization": f"Bearer {api_key}"}
        opened = await client.post("/v1/sessions", json={"session_ref": "cli-check-1"}, headers=headers)
        assert opened.status_code == 201
        session_path = f"/v1/sessions/{opened.json()['id']}"

        assert await run_cli(["rotate", "--agent-key", agent_key], settings) == 0
        # The application's start-up log lines reach stdout as well, so only the key line is taken.
        output = capsys.readouterr().out
        rotated_key = next(line for line in output.splitlines() if line.startswith("vgk_"))
        assert rotated_key.startswith("vgk_")
        assert rotated_key != api_key
        assert (await client.get(session_path, headers=headers)).status_code == 401

        fresh_headers = {"Authorization": f"Bearer {rotated_key}"}
        assert (await client.get(session_path, headers=fresh_headers)).status_code == 200

        assert await run_cli(["disable", "--agent-key", agent_key], settings) == 0
        assert (await client.get(session_path, headers=fresh_headers)).status_code == 401


async def test_cli_reports_failures_on_stderr_and_exits_with_1(api_settings_factory, capsys):
    settings = api_settings_factory()
    assert await run_cli(["rotate", "--agent-key", "no-such-agent-1"], settings) == 1
    assert "No agent is registered" in capsys.readouterr().err

    bad_arguments = ["create", "--agent-key", "Bad Key", "--name", "x", "--channel", "TEXT"]
    assert await run_cli(bad_arguments, settings) == 1
    assert "agent key must be" in capsys.readouterr().err
