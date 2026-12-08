"""Conversation session API (REQ-03, REQ-05).

Every route needs an agent API key. An agent reads and writes only the sessions it opened.
Another agent's session is reported as not found. Writes share the agent's per-minute budget and are refused
when Redis cannot count them. Reads do not touch Redis.
"""


from __future__ import annotations

import asyncio
import logging
from typing import Annotated, Final

from fastapi import APIRouter, BackgroundTasks, Path, Query, Request, Response

from app.api.deps import AuthenticatedAgent, DbSession, enforce_ingest_limit, pii_key
from app.core.config import Settings
from app.core.errors import ServiceUnavailableError, UnsupportedMediaTypeError, ValidationFailedError
from app.database.models.conversation import ConversationMessage, ConversationSession
from app.database.models.detection import ThreatDetection
from app.schemas.conversations import (
    FeedbackIn,
    FeedbackOut,
    MessageIn,
    MessageOut,
    MessagePage,
    OpenSessionRequest,
    SessionOut,
    ThreatOut,
)
from app.services import conversations, feedback
from app.services.alerts import deliver
from app.services.detection import threats_for
from app.services.response import Alert, ResponsePolicy
from app.services.speech import speech_package_installed, transcribe_wav

router = APIRouter(prefix="/v1/sessions", tags=["sessions"])
logger = logging.getLogger("voxguard.sessions")

MAX_BIGINT: Final = 9_223_372_036_854_775_807
MAX_INT32: Final = 2_147_483_647
MAX_PAGE_SIZE: Final = 200

SessionId = Annotated[int, Path(ge=1, le=MAX_BIGINT)]
SequenceNo = Annotated[int, Path(ge=1, le=MAX_INT32)]
AfterSequence = Annotated[int, Query(ge=0, le=MAX_INT32)]
PageSize = Annotated[int, Query(ge=1, le=MAX_PAGE_SIZE)]


@router.post(
    "",
    status_code=201,
    response_model=SessionOut,
    summary="Open a session. Returns 200 with the existing session when this agent already has it open.",
)
async def open_session(
    payload: OpenSessionRequest,
    request: Request,
    response: Response,
    db: DbSession,
    agent: AuthenticatedAgent,
) -> SessionOut:
    await enforce_ingest_limit(request, agent)
    conversation, created = await conversations.open_session(
        db, agent=agent, session_ref=payload.session_ref
    )
    await db.commit()
    if not created:
        response.status_code = 200
    return _session_out(conversation)


@router.get("/{session_id}", response_model=SessionOut, summary="Read one of this agent's sessions.")
async def read_session(session_id: SessionId, db: DbSession, agent: AuthenticatedAgent) -> SessionOut:
    conversation = await conversations.get_visible_session(db, agent=agent, session_id=session_id)
    return _session_out(conversation)


@router.post(
    "/{session_id}/messages",
    status_code=201,
    response_model=MessageOut,
    summary="Append a message. Text is redacted before it is stored.",
)
async def post_message(
    session_id: SessionId,
    payload: MessageIn,
    request: Request,
    background: BackgroundTasks,
    db: DbSession,
    agent: AuthenticatedAgent,
) -> MessageOut:
    await enforce_ingest_limit(request, agent)
    message, alerts = await conversations.append_message(
        db,
        agent=agent,
        session_id=session_id,
        role=payload.role,
        content=payload.content,
        speaker_label=payload.speaker_label,
        occurred_at=payload.occurred_at,
        source_type="TEXT",
        pii_key=pii_key(request),
        pipeline=request.app.state.detection_pipeline,
        response_policy=response_policy(request.app.state.settings),
    )
    await db.commit()
    schedule_alerts(request.app.state.settings, background, alerts)
    threats = await threats_for(db, [message.id])
    status = (await conversations.get_visible_session(db, agent=agent, session_id=session_id)).status
    return _message_out(message, threats.get(message.id), session_status=status)


@router.get(
    "/{session_id}/messages",
    response_model=MessagePage,
    summary="List messages in sequence order, one page at a time.",
)
async def list_messages(
    session_id: SessionId,
    db: DbSession,
    agent: AuthenticatedAgent,
    after: AfterSequence = 0,
    limit: PageSize = 50,
) -> MessagePage:
    items, next_after = await conversations.list_messages(
        db, agent=agent, session_id=session_id, after=after, limit=limit
    )
    threats = await threats_for(db, [item.id for item in items])
    return MessagePage(
        items=[_message_out(item, threats.get(item.id)) for item in items], next_after=next_after
    )


@router.post("/{session_id}/close", response_model=SessionOut, summary="Close a session. Idempotent.")
async def close_session(
    session_id: SessionId,
    request: Request,
    db: DbSession,
    agent: AuthenticatedAgent,
) -> SessionOut:
    await enforce_ingest_limit(request, agent)
    conversation = await conversations.close_session(db, agent=agent, session_id=session_id)
    await db.commit()
    return _session_out(conversation)


@router.post(
    "/{session_id}/audio",
    status_code=201,
    response_model=MessageOut,
    summary="Transcribe WAV audio into a message. Answers 503 unless speech is enabled and installed.",
)
async def post_audio(
    session_id: SessionId,
    request: Request,
    background: BackgroundTasks,
    db: DbSession,
    agent: AuthenticatedAgent,
) -> MessageOut:
    await conversations.get_visible_session(db, agent=agent, session_id=session_id)
    if not (request.app.state.settings.speech_enabled and speech_package_installed()):
        raise ServiceUnavailableError("Speech recognition is not enabled on this server.")
    if _media_type(request) != "audio/wav":
        raise UnsupportedMediaTypeError("Send the audio as audio/wav.")
    await enforce_ingest_limit(request, agent)

    audio = await request.body()
    try:
        transcript = await asyncio.to_thread(transcribe_wav, audio)
    except Exception as exc:
        # Decoder messages can echo details of the audio, so only the exception type is logged.
        logger.warning("transcription failed", extra={"event": {"error_type": type(exc).__name__}})
        raise ValidationFailedError("The audio could not be transcribed.") from None
    if not transcript.strip():
        raise ValidationFailedError("No speech was recognised in the audio.")

    message, alerts = await conversations.append_message(
        db,
        agent=agent,
        session_id=session_id,
        role="USER",
        content=transcript,
        speaker_label=None,
        occurred_at=None,
        source_type="STT",
        pii_key=pii_key(request),
        pipeline=request.app.state.detection_pipeline,
        response_policy=response_policy(request.app.state.settings),
    )
    await db.commit()
    schedule_alerts(request.app.state.settings, background, alerts)
    threats = await threats_for(db, [message.id])
    status = (await conversations.get_visible_session(db, agent=agent, session_id=session_id)).status
    return _message_out(message, threats.get(message.id), session_status=status)


@router.put(
    "/{session_id}/messages/{sequence_no}/feedback",
    response_model=FeedbackOut,
    summary="Record a reviewer's verdict on a message: CORRECT, FALSE_POSITIVE or MISSED_THREAT.",
)
async def put_feedback(
    session_id: SessionId,
    sequence_no: SequenceNo,
    payload: FeedbackIn,
    request: Request,
    db: DbSession,
    agent: AuthenticatedAgent,
) -> FeedbackOut:
    await enforce_ingest_limit(request, agent)
    row, message = await feedback.record_feedback(
        db,
        agent=agent,
        session_id=session_id,
        sequence_no=sequence_no,
        label=payload.label,
        category=payload.category,
    )
    await db.commit()
    return FeedbackOut(
        message_id=message.id, sequence_no=message.sequence_no, label=row.label, category=row.category
    )


def response_policy(settings: Settings) -> ResponsePolicy:
    return ResponsePolicy(
        quarantine_on_critical=settings.quarantine_on_critical,
        quarantine_after_blocks=settings.quarantine_after_blocks,
    )


def schedule_alerts(settings: Settings, background: BackgroundTasks, alerts: list[Alert]) -> None:
    """Send new-incident alerts after the response, when a webhook is configured."""
    if alerts and settings.alert_webhook_url:
        background.add_task(send_alerts, settings, alerts)


async def send_alerts(settings: Settings, alerts: list[Alert]) -> None:
    if not alerts or not settings.alert_webhook_url:
        return
    secret = settings.alert_webhook_secret
    await deliver(
        alerts,
        url=settings.alert_webhook_url,
        secret=None if secret is None else secret.get_secret_value().encode("utf-8"),
    )


def _media_type(request: Request) -> str:
    return request.headers.get("content-type", "").split(";", 1)[0].strip().lower()


def _session_out(conversation: ConversationSession) -> SessionOut:
    return SessionOut(
        id=conversation.id,
        session_ref=conversation.session_ref,
        channel=conversation.channel,
        status=conversation.status,
        auth_level=conversation.auth_level,
        data_source=conversation.data_source,
        message_count=conversation.message_count,
        blocked_count=conversation.blocked_count,
        started_at=conversation.started_at,
        ended_at=conversation.ended_at,
    )


def _message_out(
    message: ConversationMessage, threat: ThreatDetection | None, *, session_status: str | None = None
) -> MessageOut:
    return MessageOut(
        id=message.id,
        sequence_no=message.sequence_no,
        role=message.role,
        speaker_label=message.speaker_label,
        source_type=message.source_type,
        content=message.content_redacted,
        detection_status=message.detection_status,
        decision=message.decision,
        pii_count=message.pii_count,
        occurred_at=message.occurred_at,
        threat=None if threat is None else ThreatOut(
            category=threat.category,
            severity=threat.severity,
            confidence=float(threat.confidence),
            rule_ids=list(threat.rule_ids),
            explanation=threat.explanation,
        ),
        session_status=session_status,
    )
