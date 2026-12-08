"""Request and response models for the session API.

Request models refuse unknown fields, so a client cannot set server-owned values such as the data source, the
authentication level or the sequence number. Message content is limited to 4000 characters.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, ValidationInfo, field_validator

from app.core.taxonomy import THREAT_CATEGORIES

SESSION_REF_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$"
SPEAKER_LABEL_PATTERN = r"^[A-Za-z][A-Za-z0-9 _-]{0,63}$"
MAX_CONTENT_LENGTH = 4000


class _RequestModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class OpenSessionRequest(_RequestModel):
    session_ref: str = Field(min_length=1, max_length=64, pattern=SESSION_REF_PATTERN)


class MessageIn(_RequestModel):
    role: Literal["USER", "AGENT", "TOOL"]
    content: str = Field(min_length=1, max_length=MAX_CONTENT_LENGTH)
    speaker_label: str | None = Field(default=None, pattern=SPEAKER_LABEL_PATTERN)
    occurred_at: AwareDatetime | None = None

    @field_validator("content")
    @classmethod
    def _check_content(cls, value: str) -> str:
        if "\x00" in value:
            raise ValueError("content must not contain NUL characters")
        if not value.strip():
            raise ValueError("content must not be blank")
        return value


class SessionOut(BaseModel):
    id: int
    session_ref: str
    channel: str
    status: str
    auth_level: str
    data_source: str
    message_count: int
    blocked_count: int
    started_at: datetime
    ended_at: datetime | None


class ThreatOut(BaseModel):
    """What the detector found in a flagged message. Holds no message text."""

    category: str
    severity: str
    confidence: float
    rule_ids: list[str]
    explanation: str


class MessageOut(BaseModel):
    id: int
    sequence_no: int
    role: str
    speaker_label: str | None
    source_type: str
    content: str
    detection_status: str
    decision: str
    pii_count: int
    occurred_at: datetime
    # The fused detection when the message was flagged, else None. A flagged message is not always blocked:
    # see app.services.detection.decide.
    threat: ThreatOut | None = None
    # The session's status after this message, on the response to a new message only. QUARANTINED means the
    # automatic response locked the session: end or hand over the call (app.services.response).
    session_status: str | None = None


class CheckOut(BaseModel):
    """The verdict on text that was checked but not stored (POST .../check and the stream endpoint)."""

    stored: bool = False
    decision: str
    detection_status: str
    content: str  # the redacted text
    pii_count: int
    threat: ThreatOut | None = None
    latency_ms: float


class FeedbackIn(_RequestModel):
    """A reviewer's verdict on one message. ``category`` is for MISSED_THREAT only."""

    label: Literal["CORRECT", "FALSE_POSITIVE", "MISSED_THREAT"]
    category: Literal[THREAT_CATEGORIES] | None = None  # type: ignore[valid-type]

    @field_validator("category")
    @classmethod
    def _check_category(cls, value: str | None, info: ValidationInfo) -> str | None:
        if value is not None and info.data.get("label") != "MISSED_THREAT":
            raise ValueError("a category is given only with MISSED_THREAT")
        return value


class FeedbackOut(BaseModel):
    message_id: int
    sequence_no: int
    label: str
    category: str | None


class IncidentOut(BaseModel):
    incident_ref: str
    session_id: int | None
    title: str
    summary: str
    category: str
    severity: str
    status: str
    event_count: int
    first_seen_at: datetime
    last_seen_at: datetime


class IncidentPage(BaseModel):
    items: list[IncidentOut]


class MessagePage(BaseModel):
    items: list[MessageOut]
    next_after: int | None
