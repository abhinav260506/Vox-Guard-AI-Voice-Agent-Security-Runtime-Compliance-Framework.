"""Request and response models for the session API.

Request models refuse unknown fields, so a client cannot set server-owned values such as the data source, the
authentication level or the sequence number. Message content is limited to 4000 characters.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator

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


class MessagePage(BaseModel):
    items: list[MessageOut]
    next_after: int | None
