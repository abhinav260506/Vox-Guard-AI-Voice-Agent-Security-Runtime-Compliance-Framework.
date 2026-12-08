"""Checks before speech: partial transcripts and unspoken agent replies.

A voice platform should not wait for a finished, stored turn before it reacts. Two ways to check text first:

- POST /v1/sessions/{id}/check: one check over HTTP. Nothing is stored.
- WebSocket /v1/sessions/{id}/stream: one connection per call. Send JSON frames:
  {"type": "partial", "role": "USER", "content": "..."} checks without storing, and
  {"type": "final", "role": "USER", "content": "..."} stores the message like POST .../messages.
  Each frame gets one JSON reply: {"type": "verdict", ...} or {"type": "message", ...}, or {"type": "error"}.
  Authenticate with the same `Authorization: Bearer vgk_...` header on the handshake. Serving WebSockets with
  uvicorn needs the `websockets` package.

Partial checks count against a separate per-agent budget (ten times the ingest limit), so a stream of
partials cannot use up the budget for stored messages. A quarantine closes the stream (code 1008).
"""

from __future__ import annotations

import json
import logging
import time
from typing import Any, Final

from fastapi import APIRouter, Request, WebSocket, WebSocketDisconnect
from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthenticatedAgent, DbSession
from app.api.routes.sessions import SessionId, _message_out, response_policy, send_alerts
from app.core.errors import AppError, UnauthorizedError
from app.database.models.agents import VoiceAgent
from app.detection.results import Detection
from app.schemas.conversations import CheckOut, MessageIn, ThreatOut
from app.services import conversations
from app.services.agents import authenticate_agent
from app.services.detection import Inspection, threats_for
from app.services.rate_limit import enforce_rate_limit

router = APIRouter(prefix="/v1/sessions", tags=["stream"])
logger = logging.getLogger("voxguard.stream")

PARTIAL_BUDGET_FACTOR: Final = 10
POLICY_VIOLATION: Final = 1008
INTERNAL_ERROR: Final = 1011


@router.post(
    "/{session_id}/check",
    response_model=CheckOut,
    summary="Check text without storing it: a partial transcript, or a reply before it is spoken.",
)
async def check(
    session_id: SessionId,
    payload: MessageIn,
    request: Request,
    db: DbSession,
    agent: AuthenticatedAgent,
) -> CheckOut:
    started = time.perf_counter()
    await _enforce_partial_limit(request.app, agent)
    inspection, redaction = await conversations.check_partial(
        db,
        agent=agent,
        session_id=session_id,
        role=payload.role,
        content=payload.content,
        pipeline=request.app.state.detection_pipeline,
    )
    await db.rollback()
    return _check_out(inspection, redaction.text, redaction.total, started)


@router.websocket("/{session_id}/stream")
async def stream(websocket: WebSocket, session_id: int) -> None:
    app = websocket.app
    async with app.state.session_factory() as db:
        agent = await _authenticate(websocket, db)
        if agent is None:
            await websocket.close(code=POLICY_VIOLATION)
            return
        try:
            await conversations.get_visible_session(db, agent=agent, session_id=session_id)
        except AppError:
            await websocket.close(code=POLICY_VIOLATION)
            return
        agent_id = agent.id
        await db.rollback()
        await websocket.accept()
        try:
            while True:
                frame = await websocket.receive_text()
                # A rollback expires loaded rows, so the agent is read again for each frame. This also closes
                # the stream when the agent is disabled while the call is running.
                agent = await _active_agent(db, agent_id)
                if agent is None:
                    await websocket.send_json(_error("UNAUTHORIZED", "The agent is no longer active."))
                    await websocket.close(code=POLICY_VIOLATION)
                    return
                reply, close = await _handle(websocket, db, agent, session_id, frame)
                await websocket.send_json(reply)
                if close:
                    await websocket.close(code=POLICY_VIOLATION)
                    return
        except WebSocketDisconnect:
            return
        except Exception as exc:  # noqa: BLE001 - only the exception class is logged (no content)
            logger.error("stream failed", extra={"event": {"error_type": type(exc).__name__}})
            await db.rollback()
            await websocket.close(code=INTERNAL_ERROR)


async def _handle(
    websocket: WebSocket, db: AsyncSession, agent: VoiceAgent, session_id: int, frame: str
) -> tuple[dict[str, Any], bool]:
    """One frame in, one reply out. The flag asks the caller to close the stream (quarantine)."""
    started = time.perf_counter()
    app = websocket.app
    try:
        data = json.loads(frame)
        if not isinstance(data, dict) or data.get("type") not in ("partial", "final"):
            return _error("BAD_FRAME", 'Send {"type": "partial" or "final", "role", "content"}.'), False
        kind = data.pop("type")
        payload = MessageIn.model_validate(data)
    except (ValueError, ValidationError):
        return _error("BAD_FRAME", "The frame is not valid JSON for a message."), False

    try:
        if kind == "partial":
            await _enforce_partial_limit(app, agent)
            inspection, redaction = await conversations.check_partial(
                db,
                agent=agent,
                session_id=session_id,
                role=payload.role,
                content=payload.content,
                pipeline=app.state.detection_pipeline,
                transcript=True,  # stream frames are the platform's speech-to-text
            )
            await db.rollback()
            body = _check_out(inspection, redaction.text, redaction.total, started).model_dump(mode="json")
            return {"type": "verdict", **body}, False

        await enforce_rate_limit(
            app.state.redis,
            scope="ingest",
            subject_id=agent.id,
            limit=app.state.settings.rate_limit_ingest_per_minute,
        )
        message, alerts = await conversations.append_message(
            db,
            agent=agent,
            session_id=session_id,
            role=payload.role,
            content=payload.content,
            speaker_label=payload.speaker_label,
            occurred_at=payload.occurred_at,
            source_type="EXTERNAL",
            pii_key=app.state.settings.hmac_key_pii.get_secret_value().encode("utf-8"),
            pipeline=app.state.detection_pipeline,
            response_policy=response_policy(app.state.settings),
        )
        await db.commit()
        await send_alerts(app.state.settings, alerts)
        threats = await threats_for(db, [message.id])
        status = (await conversations.get_visible_session(db, agent=agent, session_id=session_id)).status
        # Built before the rollback, which expires the loaded rows.
        out = _message_out(message, threats.get(message.id), session_status=status).model_dump(mode="json")
        await db.rollback()
        return {"type": "message", "message": out}, status == "QUARANTINED"
    except AppError as exc:
        await db.rollback()
        return _error(exc.code, exc.message), exc.status_code == 423


def _check_out(inspection: Inspection, content: str, pii_count: int, started: float) -> CheckOut:
    return CheckOut(
        decision=inspection.decision,
        detection_status=inspection.detection_status,
        content=content,
        pii_count=pii_count,
        threat=_threat(inspection.detection),
        latency_ms=round((time.perf_counter() - started) * 1000, 2),
    )


def _threat(detection: Detection | None) -> ThreatOut | None:
    if detection is None or not detection.is_malicious:
        return None
    return ThreatOut(
        category=detection.category,
        severity=detection.severity,
        confidence=round(detection.confidence, 4),
        rule_ids=list(detection.rule_ids),
        explanation=detection.explanation[:500],
    )


def _error(code: str, message: str) -> dict[str, Any]:
    return {"type": "error", "code": code, "message": message}


async def _active_agent(db: AsyncSession, agent_id: int) -> VoiceAgent | None:
    agent = await db.get(VoiceAgent, agent_id, populate_existing=True)
    return agent if agent is not None and agent.status == "ACTIVE" else None


async def _authenticate(websocket: WebSocket, db: AsyncSession) -> VoiceAgent | None:
    scheme, _, token = websocket.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        return None
    key = websocket.app.state.settings.hmac_key_credentials.get_secret_value().encode("utf-8")
    try:
        return await authenticate_agent(db, api_key=token.strip(), hmac_key=key)
    except UnauthorizedError:
        return None


async def _enforce_partial_limit(app: Any, agent: VoiceAgent) -> None:
    await enforce_rate_limit(
        app.state.redis,
        scope="partial",
        subject_id=agent.id,
        limit=app.state.settings.rate_limit_ingest_per_minute * PARTIAL_BUDGET_FACTOR,
    )


