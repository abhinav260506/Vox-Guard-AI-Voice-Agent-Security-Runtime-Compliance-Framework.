"""Reviewer verdicts on individual messages: the labels that turn live traffic into training data.

One row per message; a later verdict replaces an earlier one. A row holds a label and, for a missed threat,
a category. It never holds text: the redacted message it labels is read at export time
(`python -m app.cli.feedback export`), so a deleted message takes its label with it.
"""

from __future__ import annotations

from typing import Final

from sqlalchemy import BigInteger, CheckConstraint, ForeignKey, Identity, Index, String
from sqlalchemy.orm import Mapped, mapped_column

from app.core.taxonomy import THREAT_CATEGORIES
from app.database.base import Base, TimestampMixin, in_list

# CORRECT: the verdict was right. FALSE_POSITIVE: flagged or blocked, but harmless.
# MISSED_THREAT: let through, but an attack.
FEEDBACK_LABELS: Final = ("CORRECT", "FALSE_POSITIVE", "MISSED_THREAT")


class MessageFeedback(TimestampMixin, Base):
    __tablename__ = "message_feedback"
    __table_args__ = (
        Index("ux_message_feedback_message", "message_id", unique=True),
        Index("ix_message_feedback_label_created", "label", "created_at"),
        CheckConstraint(in_list("label", FEEDBACK_LABELS), name="label_valid"),
        CheckConstraint(
            "category IS NULL OR " + in_list("category", THREAT_CATEGORIES), name="category_valid"
        ),
        CheckConstraint("label = 'MISSED_THREAT' OR category IS NULL", name="category_only_for_missed"),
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
    label: Mapped[str] = mapped_column(String(20), nullable=False)
    category: Mapped[str | None] = mapped_column(String(40))
