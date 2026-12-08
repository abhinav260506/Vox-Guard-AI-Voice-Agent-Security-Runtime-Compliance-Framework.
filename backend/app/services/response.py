"""Automatic response to what detection finds in a session.

After a message is inspected and recorded, this module decides whether the session needs more than a
per-message decision:

- Quarantine. A session is quarantined when a message is blocked for a CRITICAL detection
  (`quarantine_on_critical`), or when its blocked messages reach `quarantine_after_blocks`. A quarantined
  session accepts no more messages (423), so the platform should end or hand over the call.
- Critical detection. A CRITICAL detection that does not quarantine the session still opens an incident.
- Escalation. A slow build-up of weak signals, none of them blocked on its own, opens an incident for
  analysts. It reads the stored threat scores of the last ESCALATION_WINDOW caller and tool turns and never
  blocks a message. The thresholds were chosen in a simulation on the synthetic dev split
  (scripts/evaluate_heldout.py reports the same simulation on the held-out split).

Each new incident becomes an `Alert`. The route sends alerts to the configured webhook after the transaction
commits (app.services.alerts). Incidents and alerts hold categories, severities, rule identifiers, counts and
references. They never hold message text.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any, Final

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.taxonomy import SEVERITIES
from app.database.models.agents import VoiceAgent
from app.database.models.conversation import ConversationMessage, ConversationSession
from app.database.models.detection import ThreatDetection
from app.database.models.incidents import IncidentEvidence, SecurityIncident
from app.services.detection import INSPECTED_ROLES, Inspection

ESCALATION_CATEGORY: Final = "SESSION_ESCALATION"
ESCALATION_WINDOW: Final = 6
ESCALATION_FLOOR: Final = 0.30
ESCALATION_MIN_TURNS: Final = 3
ESCALATION_MIN_TOTAL: Final = 1.5


@dataclass(frozen=True, slots=True)
class ResponsePolicy:
    quarantine_on_critical: bool = True
    quarantine_after_blocks: int = 3


@dataclass(frozen=True, slots=True)
class Alert:
    """One new incident, as sent to the webhook. Holds no message text."""

    event: str  # session.quarantined, detection.critical or session.escalating
    incident_ref: str
    severity: str
    category: str
    reason: str
    agent_key: str
    session_id: int
    session_ref: str
    message_sequence_no: int
    blocked_count: int
    rule_ids: list[str] = field(default_factory=list)
    occurred_at: str = ""

    def payload(self) -> dict[str, Any]:
        return asdict(self)


def escalating(scores: list[float]) -> bool:
    """Whether recent caller and tool turns add up to a build-up of weak signals. Pure."""
    hits = [score for score in scores[-ESCALATION_WINDOW:] if score >= ESCALATION_FLOOR]
    return len(hits) >= ESCALATION_MIN_TURNS and sum(hits) >= ESCALATION_MIN_TOTAL


async def respond(
    db: AsyncSession,
    *,
    agent: VoiceAgent,
    conversation: ConversationSession,
    message: ConversationMessage,
    inspection: Inspection,
    threat: ThreatDetection | None,
    policy: ResponsePolicy,
) -> list[Alert]:
    """Quarantine the session or open incidents as the rules above say. Call after `detection.record`."""
    alerts: list[Alert] = []
    detection = inspection.detection
    if detection is None or conversation.status != "ACTIVE":
        return alerts
    now = datetime.now(UTC)
    critical = detection.is_malicious and detection.severity == "CRITICAL"

    reason = None
    if inspection.decision == "BLOCK" and critical and policy.quarantine_on_critical:
        reason = "a message was blocked for a CRITICAL detection"
    elif inspection.decision == "BLOCK" and conversation.blocked_count >= policy.quarantine_after_blocks:
        reason = f"{conversation.blocked_count} messages in the session were blocked"

    if reason is not None:
        conversation.status = "QUARANTINED"
        incident, created = await _open_incident(
            db,
            agent=agent,
            conversation=conversation,
            category=detection.category,
            severity=_at_least("HIGH", detection.severity),
            title=f"Session quarantined: {_label(detection.category)}",
            summary=f"The session was quarantined because {reason}. It accepts no more messages.",
            now=now,
        )
        if threat is not None:
            _add_detection_evidence(db, incident=incident, threat=threat, message=message)
        if created:
            alerts.append(
                _alert("session.quarantined", incident, agent, conversation, message, reason, threat, now)
            )
        return alerts

    if critical:
        incident, created = await _open_incident(
            db,
            agent=agent,
            conversation=conversation,
            category=detection.category,
            severity="CRITICAL",
            title=f"Critical detection: {_label(detection.category)}",
            summary="A message in the session was given a CRITICAL detection.",
            now=now,
        )
        if threat is not None:
            _add_detection_evidence(db, incident=incident, threat=threat, message=message)
        if created:
            reason = "a message was given a CRITICAL detection"
            alerts.append(
                _alert("detection.critical", incident, agent, conversation, message, reason, threat, now)
            )

    if message.role in INSPECTED_ROLES:
        scores = await _recent_scores(db, session_id=conversation.id)
        if escalating(scores) and not await _has_incident(db, conversation.id, ESCALATION_CATEGORY):
            total = sum(score for score in scores if score >= ESCALATION_FLOOR)
            incident, _ = await _open_incident(
                db,
                agent=agent,
                conversation=conversation,
                category=ESCALATION_CATEGORY,
                severity="MEDIUM",
                title="Escalating session: weak signals building up",
                summary=(
                    f"At least {ESCALATION_MIN_TURNS} of the last {ESCALATION_WINDOW} caller and tool turns "
                    f"scored {ESCALATION_FLOOR:.2f} or more, together {total:.2f}. No single message was "
                    "conclusive. Review the session."
                ),
                now=now,
            )
            _add_evidence(
                db,
                incident=incident,
                evidence_type="RISK_REF",
                ref_table="conversation_sessions",
                ref_id=conversation.id,
                summary="Threat scores of the recent caller and tool turns",
                snapshot={"scores": [round(score, 4) for score in scores[-ESCALATION_WINDOW:]]},
            )
            reason = "weak signals built up over several turns"
            alerts.append(
                _alert("session.escalating", incident, agent, conversation, message, reason, None, now)
            )
    return alerts


def _alert(
    event: str,
    incident: SecurityIncident,
    agent: VoiceAgent,
    conversation: ConversationSession,
    message: ConversationMessage,
    reason: str,
    threat: ThreatDetection | None,
    now: datetime,
) -> Alert:
    return Alert(
        event=event,
        incident_ref=incident.incident_ref,
        severity=incident.severity,
        category=incident.category,
        reason=reason,
        agent_key=agent.agent_key,
        session_id=conversation.id,
        session_ref=conversation.session_ref,
        message_sequence_no=message.sequence_no,
        blocked_count=conversation.blocked_count,
        rule_ids=[] if threat is None else list(threat.rule_ids),
        occurred_at=now.isoformat(),
    )


async def _open_incident(
    db: AsyncSession,
    *,
    agent: VoiceAgent,
    conversation: ConversationSession,
    category: str,
    severity: str,
    title: str,
    summary: str,
    now: datetime,
) -> tuple[SecurityIncident, bool]:
    """The session's open incident for this category, updated, or a new one. True when created."""
    existing = await db.scalar(
        select(SecurityIncident).where(
            SecurityIncident.session_id == conversation.id,
            SecurityIncident.category == category,
            SecurityIncident.status.in_(("OPEN", "INVESTIGATING")),
        )
    )
    if existing is not None:
        existing.event_count += 1
        existing.last_seen_at = now
        existing.severity = _at_least(existing.severity, severity)
        if title.startswith("Session quarantined") and not existing.title.startswith("Session quarantined"):
            existing.title, existing.summary = title, summary
        await db.flush()
        return existing, False
    incident = SecurityIncident(
        session_id=conversation.id,
        agent_id=agent.id,
        title=title[:200],
        summary=summary[:2000],
        category=category,
        severity=severity,
        status="OPEN",
        event_count=1,
        first_seen_at=now,
        last_seen_at=now,
    )
    db.add(incident)
    await db.flush()
    await db.refresh(incident, ["incident_ref"])
    return incident, True


async def _has_incident(db: AsyncSession, session_id: int, category: str) -> bool:
    found = await db.scalar(
        select(SecurityIncident.id).where(
            SecurityIncident.session_id == session_id, SecurityIncident.category == category
        )
    )
    return found is not None


async def _recent_scores(db: AsyncSession, *, session_id: int) -> list[float]:
    rows = (
        await db.scalars(
            select(ConversationMessage.threat_score)
            .where(
                ConversationMessage.session_id == session_id,
                ConversationMessage.role.in_(INSPECTED_ROLES),
                ConversationMessage.threat_score.is_not(None),
            )
            .order_by(ConversationMessage.sequence_no.desc())
            .limit(ESCALATION_WINDOW)
        )
    ).all()
    return [float(score) for score in reversed(rows)]


def _add_detection_evidence(
    db: AsyncSession, *, incident: SecurityIncident, threat: ThreatDetection, message: ConversationMessage
) -> None:
    _add_evidence(
        db,
        incident=incident,
        evidence_type="DETECTION_REF",
        ref_table="threat_detections",
        ref_id=threat.id,
        summary=f"Detection on message {message.sequence_no}: {_label(threat.category)}, {threat.severity}",
        snapshot={
            "message_sequence_no": message.sequence_no,
            "role": message.role,
            "decision": message.decision,
            "category": threat.category,
            "severity": threat.severity,
            "confidence": str(threat.confidence),
            "rule_ids": list(threat.rule_ids),
        },
    )


def _add_evidence(
    db: AsyncSession,
    *,
    incident: SecurityIncident,
    evidence_type: str,
    ref_table: str,
    ref_id: int,
    summary: str,
    snapshot: dict[str, Any],
) -> None:
    canonical = json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode("utf-8")
    db.add(
        IncidentEvidence(
            incident_id=incident.id,
            evidence_type=evidence_type,
            ref_table=ref_table,
            ref_id=ref_id,
            summary=summary[:500],
            snapshot=snapshot,
            snapshot_sha256=hashlib.sha256(canonical).hexdigest(),
        )
    )


def _at_least(floor: str, severity: str) -> str:
    return max(floor, severity, key=SEVERITIES.index)


def _label(category: str) -> str:
    return category.replace("_", " ").lower()
