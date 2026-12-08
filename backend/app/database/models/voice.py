"""Voice authenticity assessments: one per audio message (app.voice, app.services.voice).

A row holds the decision, the rule that made it, a detector score and audio quality numbers. It never holds
audio or text. `detector` names the model file and the start of its SHA-256, so a score can be traced to the
model that produced it.
"""

from __future__ import annotations

from decimal import Decimal
from typing import Any

from sqlalchemy import BigInteger, CheckConstraint, ForeignKey, Identity, Index, Numeric, String, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, TimestampMixin, in_list
from app.voice.risk import VOICE_DECISIONS, VOICE_RISK_LEVELS


class VoiceAssessment(TimestampMixin, Base):
    __tablename__ = "voice_assessments"
    __table_args__ = (
        Index("ux_voice_assessments_message", "message_id", unique=True),
        Index("ix_voice_assessments_decision_created", "decision", "created_at"),
        CheckConstraint(in_list("decision", VOICE_DECISIONS), name="decision_valid"),
        CheckConstraint(in_list("risk_level", VOICE_RISK_LEVELS), name="risk_level_valid"),
        CheckConstraint(
            "synthetic_score IS NULL OR (synthetic_score >= 0 AND synthetic_score <= 1)",
            name="synthetic_score_range",
        ),
        CheckConstraint(
            "speaker_match IS NULL OR (speaker_match >= 0 AND speaker_match <= 1)", name="speaker_match_range"
        ),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    message_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("conversation_messages.id", ondelete="CASCADE"), nullable=False
    )
    session_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("conversation_sessions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    agent_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("voice_agents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    decision: Mapped[str] = mapped_column(String(16), nullable=False)
    risk_level: Mapped[str] = mapped_column(String(16), nullable=False)
    reasons: Mapped[list[str]] = mapped_column(JSONB, nullable=False, server_default=text("'[]'::jsonb"))
    synthetic_score: Mapped[Decimal | None] = mapped_column(Numeric(5, 4))
    speaker_match: Mapped[Decimal | None] = mapped_column(Numeric(5, 4))
    detector: Mapped[str | None] = mapped_column(String(160))
    audio_quality: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
