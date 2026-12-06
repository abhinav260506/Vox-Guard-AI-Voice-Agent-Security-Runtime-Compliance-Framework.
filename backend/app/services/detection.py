"""Threat detection on ingestion (REQ-06 to REQ-12, audit finding VG-01).

Every stored message is inspected by the Phase 5 pipeline (rules, classifier, semantic fallback) plus the
session context analyser before it is committed. The outcome is recorded on the message and, when the message
is flagged, as one `threat_detections` row that holds the category, rule IDs, confidence, severity and a
templated explanation. No message text is copied into the detection row (SI-01).

Failure handling is fail closed: if a detector raises, the message is stored as `detection_status=DEGRADED`
with `decision=BLOCK`, because an uninspected message must not be passed on as safe. A flagged message is
blocked only when a deterministic rule matched; see `decide`. This is interim message-level enforcement.
Policy (OPA), risk scoring and tool-call enforcement arrive in Phases 8 to 10.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from decimal import ROUND_HALF_UP, Decimal
from pathlib import Path
from typing import Final

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.taxonomy import BENIGN, SEVERITIES
from app.database.models.conversation import ConversationMessage, ConversationSession
from app.database.models.detection import ThreatDetection
from app.detection.classifier import load_model
from app.detection.pipeline import DetectionPipeline, build_default_pipeline
from app.detection.results import Detection
from app.monitoring.context import CONTEXT_WINDOW, PriorTurn, analyse_context

MODEL_PATH: Final = Path(__file__).resolve().parents[1] / "detection" / "models" / "injection_tfidf_lr.json"
FUSION_DETECTOR: Final = "fusion"
EXPLANATION_MAX_LENGTH: Final = 500
_CONFIDENCE_STEP: Final = Decimal("0.0001")

logger = logging.getLogger("voxguard.detection")


def load_detection_pipeline(path: Path = MODEL_PATH) -> DetectionPipeline:
    """Load the JSON model and build the pipeline. Raises if the model file is missing or invalid."""
    return build_default_pipeline(load_model(path))


@dataclass(frozen=True, slots=True)
class Inspection:
    """What ingestion records for one message."""

    detection_status: str  # "OK" or "DEGRADED"
    decision: str  # "ALLOW", "REDACT" or "BLOCK"
    detection: Detection | None


def decide(detection: Detection | None, *, pii_found: bool) -> Inspection:
    """Message decision.

    - Detection failed: DEGRADED and BLOCK (fail closed).
    - Flagged and a deterministic rule matched: BLOCK. Rules had precision 1.0 on the Phase 5 dev split.
    - Flagged by the model components only: recorded as a threat detection for analysts, but not blocked.
      The classifier scores many short benign turns ("yes", "hello", "thank you") above the threshold, so a
      model-only block would stop ordinary conversations. A model never blocks on its own until it is
      retrained and measured on held-out data (Phase 14).
    - Otherwise: REDACT when PII was replaced, else ALLOW.
    """
    if detection is None:
        return Inspection(detection_status="DEGRADED", decision="BLOCK", detection=None)
    if detection.is_malicious and _rule_matched(detection):
        return Inspection(detection_status="OK", decision="BLOCK", detection=detection)
    return Inspection(detection_status="OK", decision="REDACT" if pii_found else "ALLOW", detection=detection)


def _rule_matched(detection: Detection) -> bool:
    return any(component.name == "rules" and component.value > 0.0 for component in detection.components)


async def prior_turns(db: AsyncSession, *, session_id: int) -> list[PriorTurn]:
    """The last CONTEXT_WINDOW messages of the session, oldest first, as detection outcomes only (no text)."""
    rows = (
        await db.execute(
            select(ConversationMessage.id, ThreatDetection.category, ThreatDetection.confidence)
            .outerjoin(
                ThreatDetection,
                (ThreatDetection.message_id == ConversationMessage.id)
                & (ThreatDetection.detector == FUSION_DETECTOR),
            )
            .where(ConversationMessage.session_id == session_id)
            .order_by(ConversationMessage.sequence_no.desc())
            .limit(CONTEXT_WINDOW)
        )
    ).all()
    turns = []
    for _message_id, category, confidence in reversed(rows):
        if category is None:
            turns.append(PriorTurn(is_malicious=False, category=BENIGN, confidence=0.0))
        else:
            turns.append(PriorTurn(is_malicious=True, category=category, confidence=float(confidence)))
    return turns


async def inspect(
    db: AsyncSession,
    pipeline: DetectionPipeline,
    *,
    session_id: int,
    text: str,
    pii_found: bool,
) -> Inspection:
    """Run the pipeline with session context. Any detector failure yields a DEGRADED, blocked inspection."""
    try:
        context = analyse_context(await prior_turns(db, session_id=session_id))
        detection = pipeline.analyse(text, context=context)
    except Exception as exc:  # noqa: BLE001 - fail closed; only the exception class is logged (no content)
        logger.error("detection failed; message blocked", extra={"event": {"error_type": type(exc).__name__}})
        return decide(None, pii_found=pii_found)
    return decide(detection, pii_found=pii_found)


def record(
    db: AsyncSession,
    *,
    conversation: ConversationSession,
    message: ConversationMessage,
    inspection: Inspection,
) -> ThreatDetection | None:
    """Persist a flagged detection and update the session counters. Call after the message is flushed."""
    if inspection.decision == "BLOCK":
        conversation.blocked_count += 1
    detection = inspection.detection
    if detection is None or not detection.is_malicious:
        return None
    current = conversation.risk_level_max
    if current is None or SEVERITIES.index(detection.severity) > SEVERITIES.index(current):
        conversation.risk_level_max = detection.severity
    row = ThreatDetection(
        message_id=message.id,
        session_id=conversation.id,
        category=detection.category,
        detector=FUSION_DETECTOR,
        rule_ids=list(detection.rule_ids),
        confidence=Decimal(str(detection.confidence)).quantize(_CONFIDENCE_STEP, rounding=ROUND_HALF_UP),
        severity=detection.severity,
        explanation=detection.explanation[:EXPLANATION_MAX_LENGTH],
    )
    db.add(row)
    return row
