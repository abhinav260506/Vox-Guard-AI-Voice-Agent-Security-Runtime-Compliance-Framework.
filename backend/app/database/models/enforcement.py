"""Tool invocations, policy versions, policy evaluations and risk assessments (REQ-20 to REQ-23, REQ-27).

A denied invocation can never be recorded as executed. The database enforces this (see tool_invocations).
"""

from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from typing import Any, Final

from sqlalchemy import (
    CHAR,
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Identity,
    Index,
    Integer,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, TimestampMixin, in_list
from app.database.models.detection import SEVERITIES

INVOCATION_DECISIONS: Final = ("ALLOW", "DENY")
INVOCATION_STATUSES: Final = ("PENDING", "EXECUTED", "BLOCKED", "FAILED", "QUARANTINED")
POLICY_KEYS: Final = ("authentication", "privacy", "authorization", "tool_execution", "decision")
POLICY_VERSION_STATUSES: Final = ("DRAFT", "ACTIVE", "SUPERSEDED")
EVALUATION_TYPES: Final = ("TOOL_CALL", "AGENT_OUTPUT", "SIMULATION")
OPA_STATUSES: Final = ("OK", "UNAVAILABLE", "ERROR", "SKIPPED")
RISK_LEVELS: Final = SEVERITIES


class ToolInvocation(TimestampMixin, Base):
    __tablename__ = "tool_invocations"
    __table_args__ = (
        Index("ix_tool_inv_session_created", "session_id", "created_at"),
        Index("ix_tool_inv_tool_created", "tool_name", "created_at"),
        CheckConstraint(in_list("decision", INVOCATION_DECISIONS), name="decision_valid"),
        CheckConstraint(in_list("status", INVOCATION_STATUSES), name="status_valid"),
        CheckConstraint(
            "decision = 'ALLOW' OR status IN ('BLOCKED', 'QUARANTINED')", name="denied_is_not_executed"
        ),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    session_id: Mapped[int | None] = mapped_column(
        BigInteger, ForeignKey("conversation_sessions.id", ondelete="SET NULL")
    )
    message_id: Mapped[int | None] = mapped_column(
        BigInteger, ForeignKey("conversation_messages.id", ondelete="SET NULL"), index=True
    )
    agent_id: Mapped[int | None] = mapped_column(
        BigInteger, ForeignKey("voice_agents.id", ondelete="SET NULL"), index=True
    )
    tool_name: Mapped[str] = mapped_column(String(64), nullable=False)
    arguments_redacted: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    decision: Mapped[str] = mapped_column(String(8), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, server_default="PENDING")
    policy_evaluation_id: Mapped[int | None] = mapped_column(
        BigInteger, ForeignKey("policy_evaluations.id", ondelete="SET NULL"), index=True
    )
    result_summary: Mapped[str | None] = mapped_column(String(500))


class SecurityPolicy(TimestampMixin, Base):
    __tablename__ = "security_policies"
    __table_args__ = (CheckConstraint(in_list("policy_key", POLICY_KEYS), name="policy_key_valid"),)

    id: Mapped[int] = mapped_column(Integer, Identity(), primary_key=True)
    policy_key: Mapped[str] = mapped_column(String(80), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str | None] = mapped_column(String(1000))
    mandatory: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"))


class PolicyVersion(TimestampMixin, Base):
    __tablename__ = "policy_versions"
    __table_args__ = (
        UniqueConstraint("policy_id", "version_number", name="uq_policy_versions_policy_version"),
        Index(
            "ux_policy_versions_one_active",
            "policy_id",
            unique=True,
            postgresql_where=text("status = 'ACTIVE'"),
        ),
        CheckConstraint("version_number >= 1", name="version_positive"),
        CheckConstraint(in_list("status", POLICY_VERSION_STATUSES), name="status_valid"),
        CheckConstraint(
            "status <> 'ACTIVE' OR activated_at IS NOT NULL", name="active_has_activation_time"
        ),
    )

    id: Mapped[int] = mapped_column(Integer, Identity(), primary_key=True)
    policy_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("security_policies.id", ondelete="CASCADE"), nullable=False
    )
    version_number: Mapped[int] = mapped_column(Integer, nullable=False)
    rego_source: Mapped[str] = mapped_column(Text, nullable=False)
    content_sha256: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, server_default="DRAFT")
    change_note: Mapped[str | None] = mapped_column(String(500))
    created_by: Mapped[int | None] = mapped_column(
        BigInteger, ForeignKey("users.id", ondelete="SET NULL"), index=True
    )
    activated_by: Mapped[int | None] = mapped_column(
        BigInteger, ForeignKey("users.id", ondelete="SET NULL"), index=True
    )
    activated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class PolicyEvaluation(TimestampMixin, Base):
    __tablename__ = "policy_evaluations"
    __table_args__ = (
        Index("ix_policy_eval_session_created", "session_id", "created_at"),
        Index("ix_policy_eval_decision_created", "decision", "created_at"),
        Index("ix_policy_eval_message", "message_id"),
        Index("ix_policy_eval_policy_version", "policy_version_id"),
        CheckConstraint(in_list("evaluation_type", EVALUATION_TYPES), name="evaluation_type_valid"),
        CheckConstraint(in_list("decision", INVOCATION_DECISIONS), name="decision_valid"),
        CheckConstraint(in_list("guard_decision", INVOCATION_DECISIONS), name="guard_decision_valid"),
        CheckConstraint(in_list("opa_decision", INVOCATION_DECISIONS), name="opa_decision_valid"),
        CheckConstraint(in_list("opa_status", OPA_STATUSES), name="opa_status_valid"),
        CheckConstraint(
            "(opa_status = 'OK') = (opa_decision IS NOT NULL)", name="opa_decision_matches_status"
        ),
        CheckConstraint("latency_ms >= 0", name="latency_non_negative"),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    session_id: Mapped[int | None] = mapped_column(
        BigInteger, ForeignKey("conversation_sessions.id", ondelete="SET NULL")
    )
    message_id: Mapped[int | None] = mapped_column(
        BigInteger, ForeignKey("conversation_messages.id", ondelete="SET NULL")
    )
    policy_version_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("policy_versions.id", ondelete="SET NULL")
    )
    bundle_sha256: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    evaluation_type: Mapped[str] = mapped_column(String(24), nullable=False)
    action_name: Mapped[str] = mapped_column(String(64), nullable=False)
    decision: Mapped[str] = mapped_column(String(8), nullable=False)
    guard_decision: Mapped[str] = mapped_column(String(8), nullable=False)
    opa_decision: Mapped[str | None] = mapped_column(String(8))
    opa_status: Mapped[str] = mapped_column(String(16), nullable=False)
    violated_invariants: Mapped[list[dict[str, str]]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    input_sha256: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    latency_ms: Mapped[Decimal] = mapped_column(Numeric(10, 3), nullable=False)


class RiskAssessment(TimestampMixin, Base):
    __tablename__ = "risk_assessments"
    __table_args__ = (
        Index("ix_risk_level_created", "risk_level", "created_at"),
        Index("ix_risk_session", "session_id"),
        Index("ix_risk_message", "message_id"),
        Index("ix_risk_policy_eval", "policy_evaluation_id"),
        CheckConstraint("risk_score >= 0 AND risk_score <= 100", name="score_range"),
        CheckConstraint(in_list("risk_level", RISK_LEVELS), name="risk_level_valid"),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    session_id: Mapped[int | None] = mapped_column(
        BigInteger, ForeignKey("conversation_sessions.id", ondelete="SET NULL")
    )
    message_id: Mapped[int | None] = mapped_column(
        BigInteger, ForeignKey("conversation_messages.id", ondelete="SET NULL")
    )
    policy_evaluation_id: Mapped[int | None] = mapped_column(
        BigInteger, ForeignKey("policy_evaluations.id", ondelete="SET NULL")
    )
    risk_score: Mapped[Decimal] = mapped_column(Numeric(5, 2), nullable=False)
    risk_level: Mapped[str] = mapped_column(String(16), nullable=False)
    factors: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    config_version: Mapped[str] = mapped_column(String(32), nullable=False)
