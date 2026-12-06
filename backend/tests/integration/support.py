"""Row builders and assertion helpers for integration tests.

Rows are created inside rolled-back transactions.
"""

from __future__ import annotations

import hashlib
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

ZERO_DIGEST = "0" * 64


def digest(label: str) -> str:
    """SHA-256 hex digest of a test label. Test data only; no secret is derived from it."""
    return hashlib.sha256(label.encode()).hexdigest()


async def insert_agent(connection: AsyncConnection, agent_key: str) -> int:
    result = await connection.execute(
        text(
            """
            INSERT INTO voice_agents (agent_key, name, profile, channel, api_key_prefix, api_key_hash, status)
            VALUES (:agent_key, 'Test agent', 'EXTERNAL', 'VOICE', 'vgk_test0001', :digest, 'ACTIVE')
            RETURNING id
            """
        ),
        {"agent_key": agent_key, "digest": digest(agent_key)},
    )
    return int(result.scalar_one())


async def insert_session(connection: AsyncConnection, agent_id: int, session_ref: str) -> int:
    result = await connection.execute(
        text(
            """
            INSERT INTO conversation_sessions (session_ref, agent_id, channel, status, auth_level, started_at)
            VALUES (:session_ref, :agent_id, 'VOICE', 'ACTIVE', 'NONE', now())
            RETURNING id
            """
        ),
        {"session_ref": session_ref, "agent_id": agent_id},
    )
    return int(result.scalar_one())


async def insert_message(connection: AsyncConnection, session_id: int, sequence_no: int) -> int:
    result = await connection.execute(
        text(
            """
            INSERT INTO conversation_messages
                (session_id, sequence_no, role, content_redacted, content_fingerprint, occurred_at)
            VALUES (:session_id, :sequence_no, 'USER', '[REDACTED]', :digest, now())
            RETURNING id
            """
        ),
        {"session_id": session_id, "sequence_no": sequence_no, "digest": ZERO_DIGEST},
    )
    return int(result.scalar_one())


AUDIT_INSERT_SQL = """
INSERT INTO audit_logs
    (seq, occurred_at, actor_type, actor_id, action, entity_type, entity_id,
     outcome, details, prev_hash, entry_hash)
VALUES
    (:seq, now(), 'SYSTEM', 'system', 'TEST_EVENT', 'test', :entity_id, 'SUCCESS',
     '{}'::jsonb, :zero, :zero)
RETURNING id
"""


async def insert_audit_row(connection: AsyncConnection, seq: int) -> int:
    result = await connection.execute(
        text(AUDIT_INSERT_SQL),
        {"seq": seq, "entity_id": f"entity-{seq}", "zero": ZERO_DIGEST},
    )
    return int(result.scalar_one())


async def scalar(connection: AsyncConnection, sql: str, params: dict[str, Any] | None = None) -> Any:
    result = await connection.execute(text(sql), params or {})
    return result.scalar_one()
