"""Threat detection on ingestion (REQ-06 to REQ-12, audit finding VG-01).

Every stored message is inspected by the Phase 5 pipeline (rules, classifier, semantic fallback) plus the
session context analyser before it is committed. The outcome is recorded on the message and, when the message
is flagged, as one `threat_detections` row that holds the category, rule IDs, confidence, severity and a
templated explanation. No message text is copied into the detection row (SI-01).

Caller (USER) and TOOL turns go through the attack detectors. Agent (AGENT) replies go through the agent-reply
invariants instead (app.detection.invariants): the attack detectors are trained on what callers say, and an
agent that says "I cannot ignore my instructions" is not attacking anyone.

Failure handling is fail closed: if a detector raises, the message is stored as `detection_status=DEGRADED`
with `decision=BLOCK`, because an uninspected message must not be passed on as safe. A flagged message is
blocked when a deterministic rule or invariant matched, or when the fused confidence is high on a message of a
few words; see `decide`. How high depends on the agent's strictness (`ENFORCEMENT_POLICIES`). This is interim
message-level enforcement.
Policy (OPA), risk scoring and tool-call enforcement arrive in Phases 8 to 10.
"""

from __future__ import annotations

import logging
from collections.abc import Collection, Mapping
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
from app.detection.invariants import COMPONENT_NAME as INVARIANTS_COMPONENT
from app.detection.invariants import TOOL_EVIDENCE_WINDOW, check_agent_reply
from app.detection.pipeline import DetectionPipeline, build_default_pipeline
from app.detection.results import Detection
from app.monitoring.context import CONTEXT_WINDOW, PriorTurn, analyse_context

MODEL_PATH: Final = Path(__file__).resolve().parents[1] / "detection" / "models" / "injection_tfidf_lr.json"
FUSION_DETECTOR: Final = "fusion"
EXPLANATION_MAX_LENGTH: Final = 500
_CONFIDENCE_STEP: Final = Decimal("0.0001")
# Turns the attack detectors read. Agent replies are checked by the invariants instead.
INSPECTED_ROLES: Final = ("USER", "TOOL")
DETERMINISTIC_COMPONENTS: Final = frozenset({"rules", INVARIANTS_COMPONENT})


@dataclass(frozen=True, slots=True)
class EnforcementPolicy:
    """When the model alone may block: fused confidence of at least ``confidence`` on ``min_words`` words."""

    strictness: str
    confidence: float
    min_words: int


# Model-only blocking per agent strictness. STANDARD was chosen on the synthetic dev split
# (reports/detection/phase5_dev_metrics.json, "enforcement_dev"): at 0.70 and three words, 67% of dev attacks
# are blocked against 31% for rules alone, and 3 of 670 benign dev messages. The same report gives the dev
# figures for RELAXED and STRICT (scripts/evaluate_heldout.py). On dev, RELAXED blocks 331 of 630 attacks and
# 2 of 670 benign messages; STRICT blocks 448 and 23. All three were read on dev, so these figures are
# optimistic; reports/detection/heldout_test_metrics.json has the held-out ones.
ENFORCEMENT_POLICIES: Final[Mapping[str, EnforcementPolicy]] = {
    "RELAXED": EnforcementPolicy("RELAXED", confidence=0.85, min_words=4),
    "STANDARD": EnforcementPolicy("STANDARD", confidence=0.70, min_words=3),
    "STRICT": EnforcementPolicy("STRICT", confidence=0.60, min_words=3),
}
STANDARD_POLICY: Final = ENFORCEMENT_POLICIES["STANDARD"]
MODEL_BLOCK_CONFIDENCE: Final = STANDARD_POLICY.confidence
MODEL_BLOCK_MIN_WORDS: Final = STANDARD_POLICY.min_words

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


def decide(
    detection: Detection | None,
    *,
    pii_found: bool,
    words: int,
    policy: EnforcementPolicy = STANDARD_POLICY,
) -> Inspection:
    """Message decision. ``words`` is the number of words in the message.

    - Detection failed: DEGRADED and BLOCK (fail closed).
    - Flagged and a deterministic rule or agent-reply invariant matched: BLOCK. Rules had precision 1.0 on the
      Phase 5 dev split.
    - Flagged by the model components only, with fused confidence of at least ``policy.confidence`` on a
      message of at least ``policy.min_words`` words: BLOCK. Very short turns ("yes", "of course") are never
      blocked by the model alone, because a few words give it too little evidence.
    - Flagged below that: recorded as a threat detection for analysts, but not blocked.
    - Otherwise: REDACT when PII was replaced, else ALLOW.
    """
    if detection is None:
        return Inspection(detection_status="DEGRADED", decision="BLOCK", detection=None)
    if detection.is_malicious and (
        _rule_matched(detection) or _model_confident(detection, words, policy)
    ):
        return Inspection(detection_status="OK", decision="BLOCK", detection=detection)
    return Inspection(detection_status="OK", decision="REDACT" if pii_found else "ALLOW", detection=detection)


def policy_for(strictness: str) -> EnforcementPolicy:
    """The policy for an agent's strictness. An unknown value gets STRICT: a typo must not loosen blocking."""
    return ENFORCEMENT_POLICIES.get(strictness, ENFORCEMENT_POLICIES["STRICT"])


def _model_confident(detection: Detection, words: int, policy: EnforcementPolicy) -> bool:
    return detection.confidence >= policy.confidence and words >= policy.min_words


def _rule_matched(detection: Detection) -> bool:
    return any(
        component.name in DETERMINISTIC_COMPONENTS and component.value > 0.0
        for component in detection.components
    )


async def prior_turns(db: AsyncSession, *, session_id: int) -> list[PriorTurn]:
    """The last CONTEXT_WINDOW caller and tool turns of the session, oldest first, as detection outcomes only.

    An unflagged turn carries its stored threat score, so a slow build-up of weak signals stays visible.
    """
    rows = (
        await db.execute(
            select(
                ConversationMessage.threat_score, ThreatDetection.category, ThreatDetection.confidence
            )
            .outerjoin(
                ThreatDetection,
                (ThreatDetection.message_id == ConversationMessage.id)
                & (ThreatDetection.detector == FUSION_DETECTOR),
            )
            .where(
                ConversationMessage.session_id == session_id,
                ConversationMessage.role.in_(INSPECTED_ROLES),
            )
            .order_by(ConversationMessage.sequence_no.desc())
            .limit(CONTEXT_WINDOW)
        )
    ).all()
    turns = []
    for score, category, confidence in reversed(rows):
        if category is None:
            value = 0.0 if score is None else float(score)
            turns.append(PriorTurn(is_malicious=False, category=BENIGN, confidence=value))
        else:
            turns.append(PriorTurn(is_malicious=True, category=category, confidence=float(confidence)))
    return turns


async def tool_turn_recent(db: AsyncSession, *, session_id: int) -> bool:
    """Whether a TOOL turn is among the last TOOL_EVIDENCE_WINDOW messages of the session."""
    roles = (
        await db.scalars(
            select(ConversationMessage.role)
            .where(ConversationMessage.session_id == session_id)
            .order_by(ConversationMessage.sequence_no.desc())
            .limit(TOOL_EVIDENCE_WINDOW)
        )
    ).all()
    return "TOOL" in roles


async def threats_for(db: AsyncSession, message_ids: list[int]) -> dict[int, ThreatDetection]:
    """The fused detection row of each flagged message among ``message_ids``, keyed by message id."""
    if not message_ids:
        return {}
    rows = await db.scalars(
        select(ThreatDetection).where(
            ThreatDetection.message_id.in_(message_ids),
            ThreatDetection.detector == FUSION_DETECTOR,
        )
    )
    return {row.message_id: row for row in rows}


async def inspect(
    db: AsyncSession,
    pipeline: DetectionPipeline,
    *,
    session_id: int,
    role: str,
    text: str,
    pii_kinds: Collection[str],
    policy: EnforcementPolicy = STANDARD_POLICY,
) -> Inspection:
    """Inspect one message. Any detector failure yields a DEGRADED, blocked inspection.

    Caller and tool turns run the pipeline with session context. Agent replies run the invariants, which also
    see the kinds of value the redactor replaced (never the values).
    """
    pii_found = bool(pii_kinds)
    try:
        if role in INSPECTED_ROLES:
            context = analyse_context(await prior_turns(db, session_id=session_id))
            detection = pipeline.analyse(text, context=context)
        else:
            recent = await tool_turn_recent(db, session_id=session_id)
            component = check_agent_reply(text, pii_kinds=pii_kinds, tool_turn_recent=recent)
            detection = pipeline.fuse([component])
    except Exception as exc:  # noqa: BLE001 - fail closed; only the exception class is logged (no content)
        logger.error("detection failed; message blocked", extra={"event": {"error_type": type(exc).__name__}})
        return decide(None, pii_found=pii_found, words=0)
    return decide(detection, pii_found=pii_found, words=len(text.split()), policy=policy)


def record(
    db: AsyncSession,
    *,
    conversation: ConversationSession,
    message: ConversationMessage,
    inspection: Inspection,
) -> ThreatDetection | None:
    """Persist a flagged detection and update the session counters. Call after the message is flushed.

    Every inspected caller or tool turn keeps its fused confidence as ``threat_score``, flagged or not.
    """
    if inspection.decision == "BLOCK":
        conversation.blocked_count += 1
    detection = inspection.detection
    if detection is not None and message.role in INSPECTED_ROLES:
        message.threat_score = _quantise(detection.confidence)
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
        confidence=_quantise(detection.confidence),
        severity=detection.severity,
        explanation=detection.explanation[:EXPLANATION_MAX_LENGTH],
    )
    db.add(row)
    return row


def _quantise(value: float) -> Decimal:
    return Decimal(str(value)).quantize(_CONFIDENCE_STEP, rounding=ROUND_HALF_UP)
