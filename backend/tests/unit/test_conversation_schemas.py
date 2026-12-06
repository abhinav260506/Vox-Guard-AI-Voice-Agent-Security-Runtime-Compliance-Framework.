"""Request models for the session API refuse malformed and server-owned input (422)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from app.schemas.conversations import MessageIn, OpenSessionRequest


def test_session_reference_accepts_typical_values():
    assert OpenSessionRequest(session_ref="call-2026-12-06_001").session_ref == "call-2026-12-06_001"


@pytest.mark.parametrize("value", ["", "has space", "-leading", "x" * 65, "semi;colon"])
def test_session_reference_rejects_unsafe_values(value):
    with pytest.raises(ValidationError):
        OpenSessionRequest(session_ref=value)


def test_open_request_refuses_server_owned_fields():
    with pytest.raises(ValidationError):
        OpenSessionRequest.model_validate({"session_ref": "ok-1", "data_source": "SEED_DEMO"})


def test_system_role_is_not_accepted_from_clients():
    with pytest.raises(ValidationError):
        MessageIn(role="SYSTEM", content="x")


@pytest.mark.parametrize("role", ["USER", "AGENT", "TOOL"])
def test_client_roles_are_accepted(role):
    assert MessageIn(role=role, content="x").role == role


def test_content_limit_is_4000_characters():
    assert len(MessageIn(role="USER", content="x" * 4000).content) == 4000
    with pytest.raises(ValidationError):
        MessageIn(role="USER", content="x" * 4001)


@pytest.mark.parametrize("content", ["", "   \n\t", "hello\x00world"])
def test_blank_and_nul_content_is_refused(content):
    with pytest.raises(ValidationError):
        MessageIn(role="USER", content=content)


def test_timestamps_must_carry_a_timezone_and_keep_their_offset():
    with pytest.raises(ValidationError):
        MessageIn(role="USER", content="x", occurred_at=datetime(2026, 12, 6, 10, 0))
    offset = timezone(timedelta(hours=5, minutes=30))
    accepted = MessageIn(role="USER", content="x", occurred_at=datetime(2026, 12, 6, 10, 0, tzinfo=offset))
    assert accepted.occurred_at is not None
    assert accepted.occurred_at.utcoffset() == timedelta(hours=5, minutes=30)


@pytest.mark.parametrize("label", ["9876543210", "caller@home", "x" * 65, ""])
def test_speaker_labels_must_be_plain_labels(label):
    with pytest.raises(ValidationError):
        MessageIn(role="USER", content="x", speaker_label=label)


def test_speaker_label_accepts_a_plain_role_label():
    assert MessageIn(role="AGENT", content="x", speaker_label="assistant 2").speaker_label == "assistant 2"
