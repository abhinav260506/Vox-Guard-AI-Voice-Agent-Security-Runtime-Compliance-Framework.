"""Privacy-aware logging (SI-02, TM-18). Synthetic sensitive values must never reach a log line."""

from __future__ import annotations

import json
import logging
import sys

from app.core.context import request_id_var
from app.core.logging import JsonLogFormatter
from app.core.redaction import redact_text

SYNTHETIC_EMAIL = "jane.doe@example.com"
SYNTHETIC_CARD = "4111 1111 1111 1111"
SYNTHETIC_PHONE = "+91 98765 43210"
SYNTHETIC_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJldmFsdWU"
SYNTHETIC_BEARER = "Bearer abcDEF123.token-value"
SYNTHETIC_API_KEY = "vgk_AbCdEfGhIjKlMnOpQrStUv"
SYNTHETIC_PIN = "pin=4321"


def test_redact_text_removes_each_sensitive_pattern() -> None:
    sample = " ".join(
        [
            f"contact {SYNTHETIC_EMAIL}",
            f"card {SYNTHETIC_CARD}",
            f"phone {SYNTHETIC_PHONE}",
            f"token {SYNTHETIC_JWT}",
            f"Authorization: {SYNTHETIC_BEARER}",
            f"key {SYNTHETIC_API_KEY}",
            SYNTHETIC_PIN,
        ]
    )
    cleaned = redact_text(sample)
    for raw in (
        SYNTHETIC_EMAIL,
        SYNTHETIC_CARD,
        "98765 43210",
        SYNTHETIC_JWT,
        "abcDEF123",
        SYNTHETIC_API_KEY,
        "4321",
    ):
        assert raw not in cleaned
    for placeholder in (
        "[REDACTED:EMAIL]",
        "[REDACTED:NUMBER]",
        "[REDACTED:PHONE]",
        "[REDACTED:TOKEN]",
        "[REDACTED:APIKEY]",
        "pin=[REDACTED]",
    ):
        assert placeholder in cleaned


def test_plain_numbers_that_are_not_card_or_phone_are_kept() -> None:
    # Short reference numbers and timestamps must remain readable for troubleshooting.
    text = "incident VG-INC-000123 at 2026-12-06T10:15:00.123Z status 202"
    assert redact_text(text) == text


def test_json_formatter_emits_one_valid_line_with_request_id_and_redacted_fields() -> None:
    record = logging.LogRecord(
        "voxguard.test", logging.INFO, __file__, 10, "contact %s", (SYNTHETIC_EMAIL,), None
    )
    record.event = {"card": SYNTHETIC_CARD, "route": "/api/v1/example"}
    token = request_id_var.set("req-12345678")
    try:
        line = JsonLogFormatter().format(record)
    finally:
        request_id_var.reset(token)
    assert "\n" not in line
    data = json.loads(line)
    assert data["level"] == "INFO"
    assert data["request_id"] == "req-12345678"
    assert data["route"] == "/api/v1/example"
    assert SYNTHETIC_EMAIL not in line
    assert SYNTHETIC_CARD not in line


def test_exception_text_is_redacted_in_the_stack() -> None:
    try:
        raise ValueError(f"lookup failed for {SYNTHETIC_EMAIL}")
    except ValueError:
        record = logging.LogRecord(
            "voxguard.test", logging.ERROR, __file__, 1, "unhandled", (), sys.exc_info()
        )
    line = JsonLogFormatter().format(record)
    assert SYNTHETIC_EMAIL not in line
    assert "[REDACTED:EMAIL]" in line
    assert json.loads(line)["exception_type"] == "ValueError"
