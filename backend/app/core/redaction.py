"""Best-effort redaction of sensitive values in text that leaves the process (logs, error details).

This is a second line of defence. The primary control is that content is never logged (SI-02).
Patterns here are deliberately broad: over-redacting a log line is acceptable, leaking a value is not.
"""

from __future__ import annotations

import re

_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    # JSON Web Tokens
    (re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}"), "[REDACTED:TOKEN]"),
    # Bearer credentials in headers or echoed text
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/-]+=*"), "Bearer [REDACTED]"),
    # VoxGuard agent API keys (prefix vgk_)
    (re.compile(r"\bvgk_[A-Za-z0-9_-]{16,}"), "[REDACTED:APIKEY]"),
    # Key-value pairs whose key names a secret or credential
    (
        re.compile(
            r"(?i)\b(pin|otp|password|passwd|secret|token|api[_-]?key|authorization)\b"
            r"(\"?\s*[:=]\s*\"?)([^\s\"',}&]+)"
        ),
        r"\1\2[REDACTED]",
    ),
    # E-mail addresses
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "[REDACTED:EMAIL]"),
    # Payment card numbers, grouped or plain (13 to 19 digits)
    (re.compile(r"(?<!\d)(?:\d{4}[ -]?){3}\d{1,4}(?!\d)"), "[REDACTED:NUMBER]"),
    (re.compile(r"(?<!\d)\d{13,19}(?!\d)"), "[REDACTED:NUMBER]"),
    # Indian mobile numbers, with or without +91
    (re.compile(r"(?<!\d)(?:\+?91[ -]?)?[6-9]\d{4}[ -]?\d{5}(?!\d)"), "[REDACTED:PHONE]"),
)


def redact_text(text: str) -> str:
    """Return text with known sensitive patterns replaced by labelled placeholders."""
    redacted = text
    for pattern, replacement in _RULES:
        redacted = pattern.sub(replacement, redacted)
    return redacted
