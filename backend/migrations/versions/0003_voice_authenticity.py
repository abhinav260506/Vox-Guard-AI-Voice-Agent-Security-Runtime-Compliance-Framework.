"""voice authenticity assessments

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-08 18:00:00

- conversation_sessions.voice_decision: the strictest voice authenticity decision so far (ALLOW, STEP_UP,
  RESTRICT), or NULL before any audio.
- voice_assessments: one row per audio message with the decision, the rules that made it, the detector score
  and audio quality numbers. No audio and no text.

The application role gets privileges on the new table through the default privileges set in 0001.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Frozen here on purpose: a later change to the decisions needs its own migration.
_DECISIONS = ("ALLOW", "STEP_UP", "RESTRICT")
_RISK_LEVELS = ("LOW", "MEDIUM", "HIGH")


def _in(column: str, values: Sequence[str]) -> str:
    return f"{column} IN (" + ", ".join(f"'{value}'" for value in values) + ")"


def upgrade() -> None:
    op.add_column("conversation_sessions", sa.Column("voice_decision", sa.String(length=16), nullable=True))
    op.create_check_constraint(
        op.f("ck_conversation_sessions_voice_decision_valid"),
        "conversation_sessions",
        "voice_decision IS NULL OR " + _in("voice_decision", _DECISIONS),
    )

    op.create_table(
        "voice_assessments",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=False), nullable=False),
        sa.Column("message_id", sa.BigInteger(), nullable=False),
        sa.Column("session_id", sa.BigInteger(), nullable=False),
        sa.Column("agent_id", sa.BigInteger(), nullable=False),
        sa.Column("decision", sa.String(length=16), nullable=False),
        sa.Column("risk_level", sa.String(length=16), nullable=False),
        sa.Column(
            "reasons", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("synthetic_score", sa.Numeric(5, 4), nullable=True),
        sa.Column("speaker_match", sa.Numeric(5, 4), nullable=True),
        sa.Column("detector", sa.String(length=160), nullable=True),
        sa.Column(
            "audio_quality", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(_in("decision", _DECISIONS), name=op.f("ck_voice_assessments_decision_valid")),
        sa.CheckConstraint(_in("risk_level", _RISK_LEVELS), name=op.f("ck_voice_assessments_risk_level_valid")),
        sa.CheckConstraint(
            "synthetic_score IS NULL OR (synthetic_score >= 0 AND synthetic_score <= 1)",
            name=op.f("ck_voice_assessments_synthetic_score_range"),
        ),
        sa.CheckConstraint(
            "speaker_match IS NULL OR (speaker_match >= 0 AND speaker_match <= 1)",
            name=op.f("ck_voice_assessments_speaker_match_range"),
        ),
        sa.ForeignKeyConstraint(
            ["message_id"],
            ["conversation_messages.id"],
            name=op.f("fk_voice_assessments_message_id"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["session_id"],
            ["conversation_sessions.id"],
            name=op.f("fk_voice_assessments_session_id"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["agent_id"], ["voice_agents.id"], name=op.f("fk_voice_assessments_agent_id"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_voice_assessments")),
    )
    op.create_index("ux_voice_assessments_message", "voice_assessments", ["message_id"], unique=True)
    op.create_index("ix_voice_assessments_decision_created", "voice_assessments", ["decision", "created_at"])
    op.create_index(op.f("ix_voice_assessments_session_id"), "voice_assessments", ["session_id"])
    op.create_index(op.f("ix_voice_assessments_agent_id"), "voice_assessments", ["agent_id"])


def downgrade() -> None:
    op.drop_index(op.f("ix_voice_assessments_agent_id"), table_name="voice_assessments")
    op.drop_index(op.f("ix_voice_assessments_session_id"), table_name="voice_assessments")
    op.drop_index("ix_voice_assessments_decision_created", table_name="voice_assessments")
    op.drop_index("ux_voice_assessments_message", table_name="voice_assessments")
    op.drop_table("voice_assessments")
    op.drop_constraint(
        op.f("ck_conversation_sessions_voice_decision_valid"), "conversation_sessions", type_="check"
    )
    op.drop_column("conversation_sessions", "voice_decision")
