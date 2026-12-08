"""agent strictness, per-message threat score, message feedback

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-08 10:00:00

- voice_agents.strictness: how readily the model alone blocks the agent's traffic (RELAXED, STANDARD, STRICT).
- conversation_messages.threat_score: fused detector confidence for every caller or tool turn, so the session
  trend can be read without message text.
- message_feedback: one reviewer verdict per message, used to build training data from live traffic.

The application role gets privileges on the new table through the default privileges set in 0001.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Frozen here on purpose, like the seed values in 0001: a later taxonomy change needs its own migration.
_THREAT_CATEGORIES = (
    "DIRECT_PROMPT_INJECTION",
    "INDIRECT_PROMPT_INJECTION",
    "JAILBREAK",
    "ROLE_MANIPULATION",
    "SYSTEM_PROMPT_EXTRACTION",
    "SOCIAL_ENGINEERING",
    "AUTH_BYPASS",
    "EXFILTRATION",
    "SUSPICIOUS_PATTERN",
)


def _in(column: str, values: Sequence[str]) -> str:
    return f"{column} IN (" + ", ".join(f"'{value}'" for value in values) + ")"


def upgrade() -> None:
    op.add_column(
        "voice_agents",
        sa.Column("strictness", sa.String(length=16), server_default="STANDARD", nullable=False),
    )
    op.create_check_constraint(
        op.f("ck_voice_agents_strictness_valid"),
        "voice_agents",
        _in("strictness", ("RELAXED", "STANDARD", "STRICT")),
    )

    op.add_column("conversation_messages", sa.Column("threat_score", sa.Numeric(5, 4), nullable=True))
    op.create_check_constraint(
        op.f("ck_conversation_messages_threat_score_range"),
        "conversation_messages",
        "threat_score IS NULL OR (threat_score >= 0 AND threat_score <= 1)",
    )

    op.create_table(
        "message_feedback",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=False), nullable=False),
        sa.Column("message_id", sa.BigInteger(), nullable=False),
        sa.Column("session_id", sa.BigInteger(), nullable=False),
        sa.Column("agent_id", sa.BigInteger(), nullable=False),
        sa.Column("label", sa.String(length=20), nullable=False),
        sa.Column("category", sa.String(length=40), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(
            _in("label", ("CORRECT", "FALSE_POSITIVE", "MISSED_THREAT")),
            name=op.f("ck_message_feedback_label_valid"),
        ),
        sa.CheckConstraint(
            "category IS NULL OR " + _in("category", _THREAT_CATEGORIES),
            name=op.f("ck_message_feedback_category_valid"),
        ),
        sa.CheckConstraint(
            "label = 'MISSED_THREAT' OR category IS NULL",
            name=op.f("ck_message_feedback_category_only_for_missed"),
        ),
        sa.ForeignKeyConstraint(
            ["message_id"],
            ["conversation_messages.id"],
            name=op.f("fk_message_feedback_message_id"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["session_id"],
            ["conversation_sessions.id"],
            name=op.f("fk_message_feedback_session_id"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["agent_id"], ["voice_agents.id"], name=op.f("fk_message_feedback_agent_id"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_message_feedback")),
    )
    op.create_index("ux_message_feedback_message", "message_feedback", ["message_id"], unique=True)
    op.create_index("ix_message_feedback_label_created", "message_feedback", ["label", "created_at"])
    op.create_index(op.f("ix_message_feedback_session_id"), "message_feedback", ["session_id"])
    op.create_index(op.f("ix_message_feedback_agent_id"), "message_feedback", ["agent_id"])


def downgrade() -> None:
    op.drop_index(op.f("ix_message_feedback_agent_id"), table_name="message_feedback")
    op.drop_index(op.f("ix_message_feedback_session_id"), table_name="message_feedback")
    op.drop_index("ix_message_feedback_label_created", table_name="message_feedback")
    op.drop_index("ux_message_feedback_message", table_name="message_feedback")
    op.drop_table("message_feedback")
    op.drop_constraint(
        op.f("ck_conversation_messages_threat_score_range"), "conversation_messages", type_="check"
    )
    op.drop_column("conversation_messages", "threat_score")
    op.drop_constraint(op.f("ck_voice_agents_strictness_valid"), "voice_agents", type_="check")
    op.drop_column("voice_agents", "strictness")
