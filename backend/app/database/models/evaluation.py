"""Evaluation runs (supplementary).

Per-case results are written to reports/evaluation/<run_ref>/, not stored here.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Final

from sqlalchemy import CHAR, BigInteger, CheckConstraint, DateTime, Identity, Index, String, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, TimestampMixin, in_list

EVALUATION_STATUSES: Final = ("RUNNING", "COMPLETED", "FAILED")


class EvaluationRun(TimestampMixin, Base):
    __tablename__ = "evaluation_runs"
    __table_args__ = (
        Index("ux_evaluation_runs_run_ref", "run_ref", unique=True),
        CheckConstraint(in_list("status", EVALUATION_STATUSES), name="status_valid"),
        CheckConstraint("(status = 'RUNNING') = (finished_at IS NULL)", name="finished_matches_status"),
        CheckConstraint("finished_at IS NULL OR finished_at >= started_at", name="finish_after_start"),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    run_ref: Mapped[str] = mapped_column(String(40), nullable=False)
    dataset_sha256: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    code_revision: Mapped[str] = mapped_column(String(64), nullable=False)
    detector_config: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    metrics: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default=text("'{}'::jsonb"))
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
