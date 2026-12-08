"""Baseline redaction of the text the platform stores (SI-01, REQ-05).

Stored message text is normalised (NFKC, zero-width characters removed), then matched against a fixed set
of patterns. Each match is replaced by a placeholder, and only the result is written to the database.
The raw text is never written.

This is a baseline, not complete PII detection. It covers e-mail addresses, card numbers that pass the Luhn
check, Aadhaar-format and PAN-format identifiers, Indian mobile numbers, and a password, PIN, CVV or OTP
given in words. Spoken forms, as speech-to-text writes them, are covered too (`app.privacy.spoken`): an
e-mail address read out ("john dot smith at gmail dot com"), a number read out digit by digit ("nine eight
seven six five...", "double four") and a secret read out after its name ("my pin is four three two one").
A spoken number of six digits or more that is not a phone, card or ID number is replaced as NUMBER (an
account number or a one-time code). Mobile numbers are matched in any grouping (98765 43210, 987-654-3210).

Transcripts (`transcript=True`) get one more rule. Speech-to-text writes a number read out digit by digit as
numerals, and it can mishear a digit or add one, so a card number may no longer pass the Luhn check. In a
transcript, every run of six or more digits is therefore classified like a spoken number (PHONE, CARD,
ID_NUMBER or NUMBER), whatever its checksum. Dates, year ranges and amounts written with a comma or a decimal
point, or with a currency next to them, are kept. Typed text keeps the stricter card rule, so a typed
reference number is not removed.

It does not cover names, postal addresses or free-text secrets.
Phase 6 replaces it with Presidio-based detection and labelled metrics. The log redactor in
`app.core.redaction` is a separate, broader second line of defence.
"""


from __future__ import annotations

import hashlib
import hmac
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Final

from app.privacy.spoken import (
    MIN_CREDENTIAL_DIGITS,
    NUMBER_RUN,
    SPOKEN_CREDENTIAL,
    SPOKEN_EMAIL,
    classify_digits,
    luhn_valid,
    to_digits,
)

_ZERO_WIDTH: Final = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff"))

_EMAIL: Final = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
_CARD_CANDIDATE: Final = re.compile(r"(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)")
_AADHAAR: Final = re.compile(r"(?<!\d)\d{4}[ -]?\d{4}[ -]?\d{4}(?!\d)")
_PAN: Final = re.compile(r"(?<![A-Za-z])[A-Z]{5}\d{4}[A-Z](?![A-Za-z])")
# A 10-digit Indian mobile number in any grouping: 98765 43210, 987-654-3210, 987.654.3210.
_PHONE_IN: Final = re.compile(r"(?<!\d)(?<!\d[ .-])(?:\+?91[ .-]?|0)?[6-9](?:[ .-]?\d){9}(?![ .-]?\d)")
# In a transcript: six or more digits, optionally split by spaces or dashes (not commas or points: amounts).
_TRANSCRIPT_DIGITS: Final = re.compile(r"(?<!\d)(?<!\d[ -])\d(?:[ -]?\d){5,}(?![ -]?\d)")
# A digit run right after a currency sign or right before a currency word is an amount, not an identifier.
_CURRENCY_BEFORE: Final = re.compile(r"(?i)(?:\u20b9|\brs\.?|\binr|\$)\s*$")
_CURRENCY_AFTER: Final = re.compile(r"(?i)^\s*(?:rupees?|rs\b|inr\b|dollars?|lakhs?|crores?)")
_DATE_LIKE: Final = re.compile(r"\d{1,2}-\d{1,2}-\d{2,4}|\d{4}-\d{1,2}-\d{1,2}|\d{4}-\d{2,4}")
# The value must not already be a placeholder, so a secret read out in words is counted once.
_CREDENTIAL: Final = re.compile(
    r"(?i)\b(password|passcode|pin|cvv|cvc|otp)\b((?:\s+(?:number|code|no\.?))?\s*(?:is|=|:)?\s*)"
    r"((?!\[)[^\s,.;]{3,})"
)
_EXPLICIT_VALUE: Final = re.compile(r"(?i)\bis\b|[=:]")


@dataclass(frozen=True)
class RedactionResult:
    """The text to store, and how many values of each kind were replaced."""

    text: str
    counts: dict[str, int] = field(default_factory=dict)

    @property
    def total(self) -> int:
        return sum(self.counts.values())


def normalise_content(text: str) -> str:
    """NFKC folds look-alike characters. Zero-width characters are removed so they cannot split a number."""
    return unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH)


def redact_content(text: str, *, transcript: bool = False) -> RedactionResult:
    """Normalise, then replace each sensitive match with a placeholder. Idempotent on its own output.

    ``transcript`` marks speech-to-text output, where every long digit run is a number someone read out.
    """
    counts: dict[str, int] = {}

    def count(kind: str, amount: int) -> None:
        if amount:
            counts[kind] = counts.get(kind, 0) + amount

    working, emails = _EMAIL.subn("[EMAIL]", normalise_content(text))
    count("EMAIL", emails)

    def replace_spoken_credential(match: re.Match[str]) -> str:
        number = to_digits(match.group(3))
        if number.spoken and len(number.digits) >= MIN_CREDENTIAL_DIGITS:
            count("CREDENTIAL", 1)
            return f"{match.group(1)}{match.group(2)}[CREDENTIAL]"
        return match.group(0)

    working = SPOKEN_CREDENTIAL.sub(replace_spoken_credential, working)
    working, spoken_emails = SPOKEN_EMAIL.subn("[EMAIL]", working)
    count("EMAIL", spoken_emails)

    def replace_card(match: re.Match[str]) -> str:
        digits = re.sub(r"[ -]", "", match.group(0))
        if luhn_valid(digits):
            count("CARD", 1)
            return "[CARD]"
        return match.group(0)

    working = _CARD_CANDIDATE.sub(replace_card, working)
    for kind, pattern in (("ID_NUMBER", _AADHAAR), ("ID_NUMBER", _PAN), ("PHONE", _PHONE_IN)):
        working, replaced = pattern.subn(f"[{kind}]", working)
        count(kind, replaced)

    def replace_transcript_digits(match: re.Match[str]) -> str:
        before, after = match.string[max(0, match.start() - 4) : match.start()], match.string[match.end() :]
        if (
            _DATE_LIKE.fullmatch(match.group(0))
            or _CURRENCY_BEFORE.search(before)
            or _CURRENCY_AFTER.match(after)
        ):
            return match.group(0)
        kind = classify_digits(re.sub(r"[ -]", "", match.group(0))) or "NUMBER"
        count(kind, 1)
        return f"[{kind}]"

    if transcript:
        working = _TRANSCRIPT_DIGITS.sub(replace_transcript_digits, working)

    def replace_spoken_number(match: re.Match[str]) -> str:
        number = to_digits(match.group(0))
        kind = classify_digits(number.digits) if number.spoken else None
        if kind is None:
            return match.group(0)
        count(kind, 1)
        return f"[{kind}]"

    working = NUMBER_RUN.sub(replace_spoken_number, working)

    def replace_credential(match: re.Match[str]) -> str:
        # "pin is 4321", "otp 556677", "password: sunshine" are values; "PIN with anyone" is not. A value
        # needs a digit, or an explicit "is", "=" or ":" before it.
        value, separator = match.group(3), match.group(2)
        if not (any(char.isdigit() for char in value) or _EXPLICIT_VALUE.search(separator)):
            return match.group(0)
        count("CREDENTIAL", 1)
        return f"{match.group(1)}{separator}[CREDENTIAL]"

    working = _CREDENTIAL.sub(replace_credential, working)
    return RedactionResult(text=working, counts=counts)


def content_fingerprint(stored_text: str, *, key: bytes) -> str:
    """Keyed digest of the stored (already redacted) text, so equal messages match without being stored."""
    return hmac.new(key, stored_text.encode("utf-8"), hashlib.sha256).hexdigest()
