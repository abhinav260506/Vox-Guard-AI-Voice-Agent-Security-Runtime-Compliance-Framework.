"""Security incidents, evidence and comments (REQ-28 to REQ-30).

Evidence holds redacted snapshots and a digest, so later edits can be detected. Evidence rows do not reference
their source rows with a foreign key, so they survive retention deletes.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Final

from sqlalchemy import (
    CHAR,
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Identity,
    Index,
    Integer,
    String,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, TimestampMixin, in_list
from app.database.models.detection import SEVERITIES

INCIDENT_STATUSES: Final = ("OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE")
EVIDENCE_TYPES: Final = (
    "MESSAGE_REF",
    "DETECTION_REF",
    "POLICY_EVALUATION_REF",
    "RISK_REF",
    "TOOL_INVOCATION_REF",
    "ANALYST_NOTE",
)
COMMENT_KINDS: Final = ("COMMENT", "STATUS_CHANGE", "SYSTEM")


class SecurityIncident(TimestampMixin, Base):
    __tablename__ = "security_incidents"
    __table_args__ = (
        Index("ux_security_incidents_incident_ref", "incident_ref", unique=True),
        Index("ix_incidents_status_severity", "status", "severity"),
        Index("ix_incidents_created", "created_at"),
        CheckConstraint(in_list("severity", SEVERITIES), name="severity_valid"),
        CheckConstraint(in_list("status", INCIDENT_STATUSES), name="status_valid"),
        CheckConstraint("event_count >= 1", name="event_count_positive"),
        CheckConstraint("last_seen_at >= first_seen_at", name="seen_order"),
        CheckConstraint(
            "status NOT IN ('RESOLVED', 'FALSE_POSITIVE') OR resolution_note IS NOT NULL",
            name="resolution_required",
        ),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    incident_ref: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        server_default=text("'VG-INC-' || lpad(nextval('incident_ref_seq')::text, 6, '0')"),
    )
    session_id: Mapped[int | None] = mapped_column(
        BigInteger, ForeignKey("conversation_sessions.id", ondelete="SET NULL"), index=True
    )
    agent_id: Mapped[int | None] = mapped_column(
        BigInteger, ForeignKey("voice_agents.id", ondelete="SET NULL"), index=True
    )
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    summary: Mapped[str] = mapped_column(String(2000), nullable=False)
    category: Mapped[str] = mapped_column(String(40), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, server_default="OPEN")
    assignee_id: Mapped[int | None] = mapped_column(
        BigInteger, ForeignKey("users.id", ondelete="SET NULL"), index=True
    )
    event_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("1"))
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    resolution_note: Mapped[str | None] = mapped_column(String(2000))


class IncidentEvidence(TimestampMixin, Base):
    __tablename__ = "incident_evidence"
    __table_args__ = (
        Index("ix_evidence_incident", "incident_id"),
        CheckConstraint(in_list("evidence_type", EVIDENCE_TYPES), name="evidence_type_valid"),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    incident_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("security_incidents.id", ondelete="CASCADE"), nullable=False
    )
    evidence_type: Mapped[str] = mapped_column(String(32), nullable=False)
    ref_table: Mapped[str | None] = mapped_column(String(40))
    ref_id: Mapped[int | None] = mapped_column(BigInteger)
    summary: Mapped[str] = mapped_column(String(500), nullable=False)
    snapshot: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    snapshot_sha256: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    created_by: Mapped[int | None] = mapped_column(
        BigInteger, ForeignKey("users.id", ondelete="SET NULL"), index=True
    )


class IncidentComment(TimestampMixin, Base):
    __tablename__ = "incident_comments"
    __table_args__ = (
        Index("ix_comments_incident_created", "incident_id", "created_at"),
        CheckConstraint(in_list("kind", COMMENT_KINDS), name="kind_valid"),
        CheckConstraint(
            "kind <> 'STATUS_CHANGE' OR (from_status IS NOT NULL AND to_status IS NOT NULL)",
            name="status_change_has_statuses",
        ),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    incident_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("security_incidents.id", ondelete="CASCADE"), nullable=False
    )
    author_id: Mapped[int | None] = mapped_column(
        BigInteger, ForeignKey("users.id", ondelete="SET NULL"), index=True
    )
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    from_status: Mapped[str | None] = mapped_column(String(20))
    to_status: Mapped[str | None] = mapped_column(String(20))
    body: Mapped[str] = mapped_column(String(4000), nullable=False)
