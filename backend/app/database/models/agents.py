"""Monitored voice agents and their API credentials (AS-4, TM-01).

API keys are never stored. Only an HMAC-SHA256 digest of the full key is kept, plus a short prefix for
display.
"""

from __future__ import annotations

from datetime import datetime
from typing import Final

from sqlalchemy import CHAR, BigInteger, CheckConstraint, DateTime, ForeignKey, Identity, Index, String, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, TimestampMixin, in_list

AGENT_PROFILES: Final = ("EXTERNAL", "SIMULATOR_NAIVE")
CHANNELS: Final = ("VOICE", "TEXT")
AGENT_STATUSES: Final = ("ACTIVE", "DISABLED")
# How readily the model alone may block this agent's traffic: app.services.detection.ENFORCEMENT_POLICIES.
STRICTNESS_LEVELS: Final = ("RELAXED", "STANDARD", "STRICT")


class VoiceAgent(TimestampMixin, Base):
    __tablename__ = "voice_agents"
    __table_args__ = (
        Index("ux_voice_agents_agent_key", "agent_key", unique=True),
        Index("ux_voice_agents_api_key_hash", "api_key_hash", unique=True),
        CheckConstraint(in_list("profile", AGENT_PROFILES), name="profile_valid"),
        CheckConstraint(in_list("channel", CHANNELS), name="channel_valid"),
        CheckConstraint(in_list("status", AGENT_STATUSES), name="status_valid"),
        CheckConstraint(in_list("strictness", STRICTNESS_LEVELS), name="strictness_valid"),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    agent_key: Mapped[str] = mapped_column(String(64), nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    profile: Mapped[str] = mapped_column(String(32), nullable=False, server_default="EXTERNAL")
    channel: Mapped[str] = mapped_column(String(16), nullable=False)
    api_key_prefix: Mapped[str] = mapped_column(String(12), nullable=False)
    api_key_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    allowed_tools: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    permissions: Mapped[list[str]] = mapped_column(JSONB, nullable=False, server_default=text("'[]'::jsonb"))
    status: Mapped[str] = mapped_column(String(16), nullable=False, server_default="ACTIVE")
    strictness: Mapped[str] = mapped_column(String(16), nullable=False, server_default="STANDARD")
    created_by: Mapped[int | None] = mapped_column(
        BigInteger, ForeignKey("users.id", ondelete="SET NULL"), index=True
    )
    last_rotated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
