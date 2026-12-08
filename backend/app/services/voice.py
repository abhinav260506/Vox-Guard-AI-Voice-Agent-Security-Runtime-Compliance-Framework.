"""Voice authenticity for audio messages: evidence, decision, record and response.

For each audio message the route calls `analyse_audio` (decode, preprocess, score; blocking, so it runs in
a worker thread) and then `record_assessment`, which combines that evidence with the transcript, the
platform's speaker-match score and the session's verification state (app.voice.risk), stores the result,
updates the session's voice decision and opens an incident when sensitive actions are restricted.

`record_step_up` takes the result of a verification the platform ran (OTP, call-back, knowledge check). A
pass lifts STEP_UP; a failure restricts the session. Neither changes RESTRICT back: a session restricted for
its voice stays restricted, because passing a knowledge check does not make the voice genuine.

Nothing here stores audio or text. Incidents and alerts carry decisions, rule codes and numbers.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from typing import Final

from sqlalchemy.ext.asyncio import AsyncSession

from app.database.models.agents import VoiceAgent
from app.database.models.conversation import ConversationMessage, ConversationSession
from app.database.models.voice import VoiceAssessment as VoiceAssessmentRow
from app.services.response import Alert, _add_evidence, _open_incident
from app.services.speech import decode_wav
from app.voice.detector import NO_DETECTOR, DetectorResult, SpoofModel, detect
from app.voice.preprocess import SAMPLE_RATE, AudioQuality, prepare
from app.voice.risk import (
    VoiceAssessment,
    VoiceEvidence,
    VoiceThresholds,
    assess,
    is_sensitive_request,
    strongest,
)

INCIDENT_CATEGORY: Final = "VOICE_AUTHENTICITY"
UNREADABLE: Final = AudioQuality(
    duration_s=0.0, speech_s=0.0, speech_ratio=0.0, clipped_ratio=0.0, snr_db=None, issues=("UNREADABLE",)
)


@dataclass(frozen=True, slots=True)
class AudioAnalysis:
    quality: AudioQuality
    detector: DetectorResult
    detector_configured: bool


def analyse_audio(audio: bytes, model: SpoofModel | None, *, window_seconds: float) -> AudioAnalysis:
    """Decode, preprocess and score WAV audio. Blocking. Never raises on bad audio or a failing model."""
    try:
        samples = decode_wav(audio)
    except ValueError:
        return AudioAnalysis(quality=UNREADABLE, detector=NO_DETECTOR, detector_configured=model is not None)
    prepared = prepare(samples)
    if prepared.quality.reliable:
        result = detect(model, prepared.samples, window=round(window_seconds * SAMPLE_RATE))
    else:
        result = NO_DETECTOR if model is None else DetectorResult(model.name, None, None, 0)
    return AudioAnalysis(quality=prepared.quality, detector=result, detector_configured=model is not None)


def caller_verified(conversation: ConversationSession) -> bool:
    return conversation.step_up_verified_at is not None or conversation.auth_level != "NONE"


async def record_assessment(
    db: AsyncSession,
    *,
    agent: VoiceAgent,
    conversation: ConversationSession,
    message: ConversationMessage,
    transcript: str,
    transcript_category: str | None,
    analysis: AudioAnalysis,
    speaker_match: float | None,
    thresholds: VoiceThresholds,
) -> tuple[VoiceAssessmentRow, list[Alert]]:
    evidence = VoiceEvidence(
        synthetic_score=analysis.detector.score,
        detector_configured=analysis.detector_configured,
        detector_error=analysis.detector.error,
        audio_issues=analysis.quality.issues,
        speaker_match=speaker_match,
        caller_verified=caller_verified(conversation),
        sensitive_request=is_sensitive_request(transcript),
        transcript_category=transcript_category,
    )
    verdict = assess(evidence, thresholds)
    row = VoiceAssessmentRow(
        message_id=message.id,
        session_id=conversation.id,
        agent_id=agent.id,
        decision=verdict.decision,
        risk_level=verdict.risk_level,
        reasons=list(verdict.reasons),
        synthetic_score=_decimal(analysis.detector.score),
        speaker_match=_decimal(speaker_match),
        detector=analysis.detector.model,
        audio_quality={
            **analysis.quality.as_dict(),
            "windows": analysis.detector.windows,
            "max_window_score": analysis.detector.max_score,
        },
    )
    db.add(row)
    await db.flush()
    conversation.voice_decision = strongest(conversation.voice_decision, verdict.decision)

    alerts: list[Alert] = []
    if verdict.decision == "RESTRICT":
        alert = await _restrict_incident(
            db,
            agent=agent,
            conversation=conversation,
            reason=verdict.reasons[0],
            sequence_no=message.sequence_no,
            row=row,
            verdict=verdict,
        )
        if alert is not None:
            alerts.append(alert)
    await db.flush()
    return row, alerts


async def record_step_up(
    db: AsyncSession, *, agent: VoiceAgent, conversation: ConversationSession, passed: bool
) -> list[Alert]:
    """Record a verification the platform ran. Returns alerts for a new incident, if any."""
    now = datetime.now(UTC)
    if passed:
        conversation.step_up_verified_at = now
        if conversation.voice_decision == "STEP_UP":
            conversation.voice_decision = "ALLOW"
        await db.flush()
        return []
    conversation.voice_decision = "RESTRICT"
    await db.flush()
    alert = await _restrict_incident(
        db,
        agent=agent,
        conversation=conversation,
        reason="STEP_UP_FAILED",
        sequence_no=conversation.message_count,
        row=None,
        verdict=None,
    )
    return [] if alert is None else [alert]


async def _restrict_incident(
    db: AsyncSession,
    *,
    agent: VoiceAgent,
    conversation: ConversationSession,
    reason: str,
    sequence_no: int,
    row: VoiceAssessmentRow | None,
    verdict: VoiceAssessment | None,
) -> Alert | None:
    now = datetime.now(UTC)
    incident, created = await _open_incident(
        db,
        agent=agent,
        conversation=conversation,
        category=INCIDENT_CATEGORY,
        severity="HIGH",
        title=f"Voice authenticity: sensitive actions restricted in session {conversation.session_ref}",
        summary=(
            f"Rule {reason}. The platform should refuse sensitive actions for the rest of the call and hand "
            "it to a person. A voice check is not proof of identity in either direction."
        ),
        now=now,
    )
    if row is not None and verdict is not None:
        _add_evidence(
            db,
            incident=incident,
            evidence_type="RISK_REF",
            ref_table="voice_assessments",
            ref_id=row.id,
            summary=f"Voice assessment on message {sequence_no}: {verdict.decision} ({reason})",
            snapshot={
                "message_sequence_no": sequence_no,
                "decision": verdict.decision,
                "reasons": list(verdict.reasons),
                "synthetic_score": None if row.synthetic_score is None else str(row.synthetic_score),
                "speaker_match": None if row.speaker_match is None else str(row.speaker_match),
                "detector": row.detector,
            },
        )
    if not created:
        return None
    return Alert(
        event="voice.restricted",
        incident_ref=incident.incident_ref,
        severity=incident.severity,
        category=incident.category,
        reason=reason,
        agent_key=agent.agent_key,
        session_id=conversation.id,
        session_ref=conversation.session_ref,
        message_sequence_no=sequence_no,
        blocked_count=conversation.blocked_count,
        occurred_at=now.isoformat(),
    )


def _decimal(value: float | None) -> Decimal | None:
    return None if value is None else Decimal(str(round(value, 4)))
