"""Voice agents and how they authenticate (TM-01).

The operator CLI (`python -m app.cli.agents`) creates, rotates and disables agents. Administration over HTTP
arrives with user accounts in Phase 7. Only a keyed digest of each API key is stored.
"""


from __future__ import annotations

import hmac
import re
from datetime import UTC, datetime
from typing import Final

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import ConflictError, NotFoundError, UnauthorizedError
from app.database.models.agents import AGENT_PROFILES, CHANNELS, STRICTNESS_LEVELS, VoiceAgent
from app.services.credentials import digest_api_key, is_well_formed, issue_api_key

AGENT_KEY_PATTERN: Final = re.compile(r"[a-z][a-z0-9-]{2,63}")
NAME_MAX_LENGTH: Final = 120


async def create_agent(
    db: AsyncSession,
    *,
    agent_key: str,
    name: str,
    channel: str,
    hmac_key: bytes,
    profile: str = "EXTERNAL",
    strictness: str = "STANDARD",
    created_by: int | None = None,
) -> tuple[VoiceAgent, str]:
    """Register an agent. Returns the agent and its API key; the key is not stored and is shown once."""
    _validate_registration(agent_key=agent_key, name=name, channel=channel, profile=profile)
    _validate_strictness(strictness)
    issued = issue_api_key(hmac_key=hmac_key)
    agent = VoiceAgent(
        agent_key=agent_key,
        name=name.strip(),
        profile=profile,
        channel=channel,
        api_key_prefix=issued.prefix,
        api_key_hash=issued.digest,
        allowed_tools=[],
        permissions=[],
        status="ACTIVE",
        strictness=strictness,
        created_by=created_by,
    )
    db.add(agent)
    try:
        await db.flush()
    except IntegrityError:
        raise ConflictError("An agent with this key already exists.") from None
    return agent, issued.plaintext


async def rotate_api_key(db: AsyncSession, *, agent_key: str, hmac_key: bytes) -> str:
    """Replace the key. The previous digest is overwritten in the same flush, so the old key stops working."""
    agent = await get_agent(db, agent_key=agent_key)
    issued = issue_api_key(hmac_key=hmac_key)
    agent.api_key_prefix = issued.prefix
    agent.api_key_hash = issued.digest
    agent.last_rotated_at = datetime.now(UTC)
    await db.flush()
    return issued.plaintext


async def disable_agent(db: AsyncSession, *, agent_key: str) -> VoiceAgent:
    agent = await get_agent(db, agent_key=agent_key)
    agent.status = "DISABLED"
    await db.flush()
    return agent


async def set_strictness(db: AsyncSession, *, agent_key: str, strictness: str) -> VoiceAgent:
    """Change how readily the model alone may block this agent's traffic. Takes effect on the next message."""
    _validate_strictness(strictness)
    agent = await get_agent(db, agent_key=agent_key)
    agent.strictness = strictness
    await db.flush()
    return agent


async def get_agent(db: AsyncSession, *, agent_key: str) -> VoiceAgent:
    agent = await db.scalar(select(VoiceAgent).where(VoiceAgent.agent_key == agent_key))
    if agent is None:
        raise NotFoundError("No agent is registered with that key.")
    return agent


async def authenticate_agent(db: AsyncSession, *, api_key: str, hmac_key: bytes) -> VoiceAgent:
    """Return the active agent that owns the key. Unknown, malformed and disabled keys get the same 401."""
    if not is_well_formed(api_key):
        raise UnauthorizedError()
    digest = digest_api_key(api_key, hmac_key=hmac_key)
    agent = await db.scalar(select(VoiceAgent).where(VoiceAgent.api_key_hash == digest))
    if agent is None or not hmac.compare_digest(agent.api_key_hash, digest) or agent.status != "ACTIVE":
        raise UnauthorizedError()
    return agent


def _validate_registration(*, agent_key: str, name: str, channel: str, profile: str) -> None:
    if AGENT_KEY_PATTERN.fullmatch(agent_key) is None:
        raise ValueError(
            "agent key must be 3 to 64 characters: lowercase letters, digits and hyphens, "
            "starting with a letter"
        )
    if not 1 <= len(name.strip()) <= NAME_MAX_LENGTH:
        raise ValueError(f"name must be 1 to {NAME_MAX_LENGTH} characters")
    if channel not in CHANNELS:
        raise ValueError("channel must be one of: " + ", ".join(CHANNELS))
    if profile not in AGENT_PROFILES:
        raise ValueError("profile must be one of: " + ", ".join(AGENT_PROFILES))


def _validate_strictness(strictness: str) -> None:
    if strictness not in STRICTNESS_LEVELS:
        raise ValueError("strictness must be one of: " + ", ".join(STRICTNESS_LEVELS))
