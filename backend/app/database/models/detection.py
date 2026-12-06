"""Detection results and model records (REQ-06 to REQ-10).

Evidence stores rule IDs, offsets and keyed fingerprints. It never stores message content (SI-01).
"""

from __future__ import annotations

from decimal import Decimal
from typing import Any, Final

from sqlalchemy import (
    CHAR,
    BigInteger,
    Boolean,
    CheckConstraint,
    ForeignKey,
    Identity,
    Index,
    Integer,
    Numeric,
    String,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.core.taxonomy import SEVERITIES, THREAT_CATEGORIES, THREAT_DETECTORS
from app.database.base import Base, TimestampMixin, in_list

PII_DETECTORS: Final = ("presidio", "custom")
PII_ACTIONS: Final = ("REDACTED", "ALLOWED", "BLOCKED")
PII_SOURCE_ROLES: Final = ("USER", "AGENT", "TOOL")
MODEL_TYPES: Final = (
    "RULES",
    "TFIDF_LR",
    "SEMANTIC_EMBEDDING",
    "SEMANTIC_TFIDF_FALLBACK",
    "PII_RECOGNISER",
    "PII_NER",
)


class ThreatDetection(TimestampMixin, Base):
    __tablename__ = "threat_detections"
    __table_args__ = (
        Index("ix_threat_category_created", "category", "created_at"),
        Index("ix_threat_session_created", "session_id", "created_at"),
        Index("ix_threat_message", "message_id"),
        CheckConstraint(in_list("category", THREAT_CATEGORIES), name="category_valid"),
        CheckConstraint(in_list("detector", THREAT_DETECTORS), name="detector_valid"),
        CheckConstraint(in_list("severity", SEVERITIES), name="severity_valid"),
        CheckConstraint("confidence >= 0 AND confidence <= 1", name="confidence_range"),
        CheckConstraint(
            "(span_start IS NULL) = (span_end IS NULL) AND "
            "(span_start IS NULL OR (span_start >= 0 AND span_end >= span_start))",
            name="span_valid",
        ),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    message_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("conversation_messages.id", ondelete="CASCADE"), nullable=False
    )
    session_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("conversation_sessions.id", ondelete="CASCADE"), nullable=False
    )
    category: Mapped[str] = mapped_column(String(40), nullable=False)
    detector: Mapped[str] = mapped_column(String(32), nullable=False)
    rule_ids: Mapped[list[str]] = mapped_column(JSONB, nullable=False, server_default=text("'[]'::jsonb"))
    confidence: Mapped[Decimal] = mapped_column(Numeric(5, 4), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    explanation: Mapped[str] = mapped_column(String(500), nullable=False)
    span_start: Mapped[int | None] = mapped_column(Integer)
    span_end: Mapped[int | None] = mapped_column(Integer)
    model_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("model_metadata.id", ondelete="SET NULL"), index=True
    )
    evaluation_run_id: Mapped[int | None] = mapped_column(
        BigInteger, ForeignKey("evaluation_runs.id", ondelete="SET NULL"), index=True
    )


class PiiDetection(TimestampMixin, Base):
    __tablename__ = "pii_detections"
    __table_args__ = (
        Index("ix_pii_message", "message_id"),
        Index("ix_pii_session", "session_id"),
        Index("ix_pii_entity_created", "entity_type", "created_at"),
        Index("ix_pii_violation_created", "violation", "created_at"),
        CheckConstraint(in_list("sensitivity", SEVERITIES), name="sensitivity_valid"),
        CheckConstraint(in_list("detector", PII_DETECTORS), name="detector_valid"),
        CheckConstraint(in_list("action", PII_ACTIONS), name="action_valid"),
        CheckConstraint(in_list("source_role", PII_SOURCE_ROLES), name="source_role_valid"),
        CheckConstraint("start_offset >= 0 AND end_offset > start_offset", name="offsets_valid"),
        CheckConstraint("score >= 0 AND score <= 1", name="score_range"),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    message_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("conversation_messages.id", ondelete="CASCADE"), nullable=False
    )
    session_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("conversation_sessions.id", ondelete="CASCADE"), nullable=False
    )
    entity_type: Mapped[str] = mapped_column(String(40), nullable=False)
    sensitivity: Mapped[str] = mapped_column(String(16), nullable=False)
    start_offset: Mapped[int] = mapped_column(Integer, nullable=False)
    end_offset: Mapped[int] = mapped_column(Integer, nullable=False)
    score: Mapped[Decimal] = mapped_column(Numeric(5, 4), nullable=False)
    detector: Mapped[str] = mapped_column(String(32), nullable=False)
    value_fingerprint: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    masked_preview: Mapped[str | None] = mapped_column(String(16))
    action: Mapped[str] = mapped_column(String(16), nullable=False)
    source_role: Mapped[str] = mapped_column(String(16), nullable=False)
    violation: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))


class ModelMetadata(TimestampMixin, Base):
    __tablename__ = "model_metadata"
    __table_args__ = (
        UniqueConstraint("model_name", "version", name="uq_model_metadata_name_version"),
        CheckConstraint(in_list("model_type", MODEL_TYPES), name="model_type_valid"),
    )

    id: Mapped[int] = mapped_column(Integer, Identity(), primary_key=True)
    model_name: Mapped[str] = mapped_column(String(80), nullable=False)
    model_type: Mapped[str] = mapped_column(String(32), nullable=False)
    version: Mapped[str] = mapped_column(String(32), nullable=False)
    artifact_path: Mapped[str | None] = mapped_column(String(255))
    artifact_sha256: Mapped[str | None] = mapped_column(CHAR(64))
    licence: Mapped[str] = mapped_column(String(64), nullable=False)
    training_dataset_sha256: Mapped[str | None] = mapped_column(CHAR(64))
    training_summary: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
