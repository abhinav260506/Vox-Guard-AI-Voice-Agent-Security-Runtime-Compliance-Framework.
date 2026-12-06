"""Hash-chained audit log (SI-02, SI-05, REQ-24 to REQ-26).

Rows are append-only. Two layers enforce it: the application role has no UPDATE, DELETE or TRUNCATE privilege
on this table, and a database trigger rejects those statements for every role. Both are created by the first
migration and tested in the integration suite.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Final

from sqlalchemy import CHAR, BigInteger, CheckConstraint, DateTime, Identity, Index, String, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, TimestampMixin, in_list

ACTOR_TYPES: Final = ("USER", "AGENT", "SYSTEM")
AUDIT_OUTCOMES: Final = ("SUCCESS", "DENY", "FAILURE")
GENESIS_HASH: Final = "0" * 64


class AuditLog(TimestampMixin, Base):
    __tablename__ = "audit_logs"
    __table_args__ = (
        Index("ux_audit_logs_seq", "seq", unique=True),
        Index("ix_audit_occurred", "occurred_at"),
        Index("ix_audit_action", "action"),
        Index("ix_audit_entity", "entity_type", "entity_id"),
        CheckConstraint("seq >= 1", name="seq_positive"),
        CheckConstraint(in_list("actor_type", ACTOR_TYPES), name="actor_type_valid"),
        CheckConstraint(in_list("outcome", AUDIT_OUTCOMES), name="outcome_valid"),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    seq: Mapped[int] = mapped_column(BigInteger, nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    actor_type: Mapped[str] = mapped_column(String(16), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(64), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    entity_type: Mapped[str] = mapped_column(String(40), nullable=False)
    entity_id: Mapped[str] = mapped_column(String(64), nullable=False)
    outcome: Mapped[str] = mapped_column(String(16), nullable=False)
    details: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default=text("'{}'::jsonb"))
    prev_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    entry_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False)
