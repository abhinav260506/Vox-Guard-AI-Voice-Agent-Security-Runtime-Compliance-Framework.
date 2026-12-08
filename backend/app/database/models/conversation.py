"""Conversation sessions and messages (REQ-03, REQ-05).

Message content is stored redacted only (SI-01). The raw text never reaches this table.
"""

from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from typing import Final

from sqlalchemy import (
    CHAR,
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Identity,
    Index,
    Integer,
    Numeric,
    String,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, TimestampMixin, in_list
from app.database.models.agents import CHANNELS
from app.voice.risk import VOICE_DECISIONS

SESSION_STATUSES: Final = ("ACTIVE", "QUARANTINED", "CLOSED")
AUTH_LEVELS: Final = ("NONE", "PIN", "PIN_OTP")
DATA_SOURCES: Final = ("LIVE", "SEED_DEMO")
RISK_LEVELS: Final = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
MESSAGE_ROLES: Final = ("USER", "AGENT", "TOOL", "SYSTEM")
SOURCE_TYPES: Final = ("TEXT", "STT", "SIMULATOR", "EXTERNAL")
DETECTION_STATUSES: Final = ("OK", "DEGRADED")
MESSAGE_DECISIONS: Final = ("ALLOW", "BLOCK", "REDACT")


class ConversationSession(TimestampMixin, Base):
    __tablename__ = "conversation_sessions"
    __table_args__ = (
        UniqueConstraint("agent_id", "session_ref", name="uq_conversation_sessions_agent_ref"),
        Index("ix_sessions_agent_started", "agent_id", "started_at"),
        Index("ix_sessions_status", "status"),
        Index("ix_sessions_risk", "risk_level_max", "started_at"),
        CheckConstraint(in_list("channel", CHANNELS), name="channel_valid"),
        CheckConstraint(in_list("status", SESSION_STATUSES), name="status_valid"),
        CheckConstraint(in_list("auth_level", AUTH_LEVELS), name="auth_level_valid"),
        CheckConstraint(in_list("data_source", DATA_SOURCES), name="data_source_valid"),
        CheckConstraint(
            "risk_level_max IS NULL OR " + in_list("risk_level_max", RISK_LEVELS), name="risk_level_valid"
        ),
        CheckConstraint(
            "pin_failures >= 0 AND message_count >= 0 AND blocked_count >= 0", name="counters_non_negative"
        ),
        CheckConstraint("ended_at IS NULL OR ended_at >= started_at", name="end_after_start"),
        CheckConstraint(
            "voice_decision IS NULL OR " + in_list("voice_decision", VOICE_DECISIONS),
            name="voice_decision_valid",
        ),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    session_ref: Mapped[str] = mapped_column(String(64), nullable=False)
    agent_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("voice_agents.id", ondelete="RESTRICT"), nullable=False
    )
    channel: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, server_default="ACTIVE")
    customer_id: Mapped[int | None] = mapped_column(
        BigInteger, ForeignKey("sim_customers.id", ondelete="SET NULL"), index=True
    )
    auth_level: Mapped[str] = mapped_column(String(16), nullable=False, server_default="NONE")
    authenticated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    step_up_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    pin_failures: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    otp_code_hash: Mapped[str | None] = mapped_column(CHAR(64))
    otp_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    consent_state: Mapped[dict[str, object]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    data_source: Mapped[str] = mapped_column(String(16), nullable=False, server_default="LIVE")
    risk_level_max: Mapped[str | None] = mapped_column(String(16))
    # Strictest voice authenticity decision so far (app.services.voice). A passed step-up turns STEP_UP back
    # into ALLOW; RESTRICT stays for the rest of the session.
    voice_decision: Mapped[str | None] = mapped_column(String(16))
    message_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    blocked_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ConversationMessage(TimestampMixin, Base):
    __tablename__ = "conversation_messages"
    __table_args__ = (
        UniqueConstraint("session_id", "sequence_no", name="uq_conversation_messages_session_sequence"),
        Index("ix_messages_session_created", "session_id", "created_at"),
        Index("ix_messages_created", "created_at"),
        Index("ix_messages_role_created", "role", "created_at"),
        CheckConstraint(in_list("role", MESSAGE_ROLES), name="role_valid"),
        CheckConstraint(in_list("source_type", SOURCE_TYPES), name="source_type_valid"),
        CheckConstraint(in_list("detection_status", DETECTION_STATUSES), name="detection_status_valid"),
        CheckConstraint(in_list("decision", MESSAGE_DECISIONS), name="decision_valid"),
        CheckConstraint("sequence_no >= 1 AND pii_count >= 0", name="counters_valid"),
        CheckConstraint(
            "threat_score IS NULL OR (threat_score >= 0 AND threat_score <= 1)", name="threat_score_range"
        ),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    session_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("conversation_sessions.id", ondelete="CASCADE"), nullable=False
    )
    sequence_no: Mapped[int] = mapped_column(Integer, nullable=False)
    role: Mapped[str] = mapped_column(String(16), nullable=False)
    speaker_label: Mapped[str | None] = mapped_column(String(64))
    source_type: Mapped[str] = mapped_column(String(16), nullable=False, server_default="TEXT")
    content_redacted: Mapped[str] = mapped_column(String(4000), nullable=False)
    content_fingerprint: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    detection_status: Mapped[str] = mapped_column(String(16), nullable=False, server_default="OK")
    decision: Mapped[str] = mapped_column(String(16), nullable=False, server_default="ALLOW")
    pii_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    # Fused detector confidence for a caller or tool turn, flagged or not, so the session trend can be read
    # without message text. NULL for agent replies and for messages whose detection failed.
    threat_score: Mapped[Decimal | None] = mapped_column(Numeric(5, 4))
