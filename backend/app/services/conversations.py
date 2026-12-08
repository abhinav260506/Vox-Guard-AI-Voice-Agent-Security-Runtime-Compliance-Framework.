"""Conversation sessions and messages (REQ-03, REQ-05).

Every query is scoped to the calling agent. A session that belongs to another agent is reported as not
found, so its existence is not revealed (BOLA). Writes lock the session row, so the sequence numbers of one
session never collide. Message text is redacted before storage, so only the redacted text is kept (SI-01).
Each message is inspected by the detection pipeline before it is stored (app.services.detection, VG-01).
"""


from __future__ import annotations

from datetime import UTC, datetime
from typing import Final

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import ConflictError, LockedError, NotFoundError, ValidationFailedError
from app.database.models.agents import VoiceAgent
from app.database.models.conversation import ConversationMessage, ConversationSession
from app.detection.pipeline import DetectionPipeline
from app.privacy.redaction import RedactionResult, content_fingerprint, redact_content
from app.schemas.conversations import MAX_CONTENT_LENGTH
from app.services import detection as detection_service
from app.services import response as response_service
from app.services.response import Alert, ResponsePolicy

# Speech-to-text output: VoxGuard's own transcription (STT) and transcripts the platform streams
# (EXTERNAL).
TRANSCRIPT_SOURCES: Final = ("STT", "EXTERNAL")


async def open_session(
    db: AsyncSession, *, agent: VoiceAgent, session_ref: str
) -> tuple[ConversationSession, bool]:
    """Open a session or return this agent's active one. The flag is True when a session was created."""
    existing = await db.scalar(
        select(ConversationSession).where(
            ConversationSession.agent_id == agent.id,
            ConversationSession.session_ref == session_ref,
        )
    )
    if existing is not None:
        if existing.status == "QUARANTINED":
            raise LockedError()
        if existing.status == "CLOSED":
            raise ConflictError("The session reference belongs to a closed session.")
        return existing, False

    conversation = ConversationSession(
        session_ref=session_ref,
        agent_id=agent.id,
        channel=agent.channel,
        status="ACTIVE",
        auth_level="NONE",
        data_source="LIVE",
        consent_state={},
        pin_failures=0,
        message_count=0,
        blocked_count=0,
        started_at=datetime.now(UTC),
    )
    db.add(conversation)
    try:
        await db.flush()
    except IntegrityError:
        raise ConflictError("The session reference is already in use.") from None
    await db.refresh(conversation)
    return conversation, True


async def get_visible_session(db: AsyncSession, *, agent: VoiceAgent, session_id: int) -> ConversationSession:
    return await _find_for_agent(db, agent=agent, session_id=session_id, lock=False)


async def append_message(
    db: AsyncSession,
    *,
    agent: VoiceAgent,
    session_id: int,
    role: str,
    content: str,
    speaker_label: str | None,
    occurred_at: datetime | None,
    source_type: str,
    pii_key: bytes,
    pipeline: DetectionPipeline,
    response_policy: ResponsePolicy | None = None,
) -> tuple[ConversationMessage, list[Alert]]:
    """Redact, inspect and store one message, then apply the automatic response.

    Returns the stored message and the alerts for incidents this message opened. The caller sends the alerts
    after it commits.
    """
    conversation = await _find_for_agent(db, agent=agent, session_id=session_id, lock=True)
    if conversation.status == "QUARANTINED":
        raise LockedError()
    if conversation.status == "CLOSED":
        raise ConflictError("The session is closed and accepts no more messages.")

    redaction = redact_content(content, transcript=source_type in TRANSCRIPT_SOURCES)
    if not redaction.text.strip():
        raise ValidationFailedError("The message is empty once normalised.")
    if len(redaction.text) > MAX_CONTENT_LENGTH:
        raise ValidationFailedError(
            f"The message is longer than {MAX_CONTENT_LENGTH} characters once normalised."
        )

    # Detection reads the original text in memory only; it is never stored or logged.
    inspection = await detection_service.inspect(
        db,
        pipeline,
        session_id=conversation.id,
        role=role,
        text=content,
        pii_kinds=frozenset(redaction.counts),
        policy=detection_service.policy_for(agent.strictness),
    )

    sequence = conversation.message_count + 1
    message = ConversationMessage(
        session_id=conversation.id,
        sequence_no=sequence,
        role=role,
        speaker_label=speaker_label,
        source_type=source_type,
        content_redacted=redaction.text,
        content_fingerprint=content_fingerprint(redaction.text, key=pii_key),
        occurred_at=(occurred_at or datetime.now(UTC)).astimezone(UTC),
        detection_status=inspection.detection_status,
        decision=inspection.decision,
        pii_count=redaction.total,
    )
    db.add(message)
    conversation.message_count = sequence
    await db.flush()
    threat = detection_service.record(db, conversation=conversation, message=message, inspection=inspection)
    await db.flush()
    alerts = await response_service.respond(
        db,
        agent=agent,
        conversation=conversation,
        message=message,
        inspection=inspection,
        threat=threat,
        policy=response_policy or ResponsePolicy(),
    )
    await db.flush()
    await db.refresh(message)
    return message, alerts


async def check_partial(
    db: AsyncSession,
    *,
    agent: VoiceAgent,
    session_id: int,
    role: str,
    content: str,
    pipeline: DetectionPipeline,
    transcript: bool = False,
) -> tuple[detection_service.Inspection, RedactionResult]:
    """Inspect text without storing it: a partial transcript, or a reply the agent has not spoken yet.

    Same detectors, session context and strictness as a stored message. Nothing is written, so a check never
    changes counters, opens incidents or quarantines the session; the final text is posted as a message.
    """
    conversation = await _find_for_agent(db, agent=agent, session_id=session_id, lock=False)
    if conversation.status == "QUARANTINED":
        raise LockedError()
    if conversation.status == "CLOSED":
        raise ConflictError("The session is closed and accepts no more messages.")
    redaction = redact_content(content, transcript=transcript)
    if not redaction.text.strip():
        raise ValidationFailedError("The message is empty once normalised.")
    inspection = await detection_service.inspect(
        db,
        pipeline,
        session_id=conversation.id,
        role=role,
        text=content,
        pii_kinds=frozenset(redaction.counts),
        policy=detection_service.policy_for(agent.strictness),
    )
    return inspection, redaction


async def list_messages(
    db: AsyncSession, *, agent: VoiceAgent, session_id: int, after: int, limit: int
) -> tuple[list[ConversationMessage], int | None]:
    """One page of messages in sequence order. `next_after` is the cursor for the next page, or None."""
    conversation = await _find_for_agent(db, agent=agent, session_id=session_id, lock=False)
    rows = (
        await db.scalars(
            select(ConversationMessage)
            .where(
                ConversationMessage.session_id == conversation.id,
                ConversationMessage.sequence_no > after,
            )
            .order_by(ConversationMessage.sequence_no)
            .limit(limit + 1)
        )
    ).all()
    has_more = len(rows) > limit
    page = list(rows[:limit])
    next_after = page[-1].sequence_no if has_more and page else None
    return page, next_after


async def close_session(db: AsyncSession, *, agent: VoiceAgent, session_id: int) -> ConversationSession:
    """Close an active session. Closing a closed session changes nothing and succeeds."""
    conversation = await _find_for_agent(db, agent=agent, session_id=session_id, lock=True)
    if conversation.status == "QUARANTINED":
        raise LockedError()
    if conversation.status == "ACTIVE":
        conversation.status = "CLOSED"
        conversation.ended_at = datetime.now(UTC)
        await db.flush()
        await db.refresh(conversation)
    return conversation


async def _find_for_agent(
    db: AsyncSession, *, agent: VoiceAgent, session_id: int, lock: bool
) -> ConversationSession:
    statement = select(ConversationSession).where(
        ConversationSession.id == session_id,
        ConversationSession.agent_id == agent.id,
    )
    if lock:
        statement = statement.with_for_update()
    conversation = await db.scalar(statement)
    if conversation is None:
        raise NotFoundError()
    return conversation
