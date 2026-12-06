"""SIEM event outbox (REQ-33 to REQ-37, ADR-012).

Each event has a UUID that consumers use for idempotency. The export worker claims PENDING rows with
SKIP LOCKED, using the partial index ix_siem_pending.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Final

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Identity,
    Index,
    Integer,
    SmallInteger,
    String,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, TimestampMixin, in_list

SIEM_SEVERITIES: Final = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
EXPORT_STATUSES: Final = ("PENDING", "EXPORTED", "FAILED")


class SiemEvent(TimestampMixin, Base):
    __tablename__ = "siem_events"
    __table_args__ = (
        Index("ux_siem_events_event_uuid", "event_uuid", unique=True),
        Index("ix_siem_event_time", "event_time"),
        Index("ix_siem_pending", "id", postgresql_where=text("export_status = 'PENDING'")),
        CheckConstraint(in_list("severity", SIEM_SEVERITIES), name="severity_valid"),
        CheckConstraint(
            "(severity, severity_numeric) IN "
            "(('LOW', 2), ('MEDIUM', 5), ('HIGH', 8), ('CRITICAL', 10))",
            name="severity_mapping",
        ),
        CheckConstraint(in_list("export_status", EXPORT_STATUSES), name="export_status_valid"),
        CheckConstraint("export_attempts >= 0", name="export_attempts_non_negative"),
        CheckConstraint(
            "(export_status = 'EXPORTED') = (exported_at IS NOT NULL)",
            name="exported_at_matches_status",
        ),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    event_uuid: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    event_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    schema_version: Mapped[str] = mapped_column(String(8), nullable=False, server_default="1.0")
    event_type: Mapped[str] = mapped_column(String(40), nullable=False)
    category: Mapped[str] = mapped_column(String(40), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    severity_numeric: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    session_id: Mapped[int | None] = mapped_column(
        BigInteger, ForeignKey("conversation_sessions.id", ondelete="SET NULL"), index=True
    )
    incident_id: Mapped[int | None] = mapped_column(
        BigInteger, ForeignKey("security_incidents.id", ondelete="SET NULL"), index=True
    )
    rule_refs: Mapped[list[str]] = mapped_column(JSONB, nullable=False, server_default=text("'[]'::jsonb"))
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default=text("'{}'::jsonb"))
    export_status: Mapped[str] = mapped_column(String(16), nullable=False, server_default="PENDING")
    export_attempts: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    last_error: Mapped[str | None] = mapped_column(String(500))
    exported_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
