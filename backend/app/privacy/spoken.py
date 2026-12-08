"""Spoken forms of personal data, as speech-to-text writes them (PRB-011).

A caller who reads out an e-mail address or a number is transcribed as words: "john dot smith at gmail dot
com", "nine eight seven six five, four three two one zero", "my pin is four three two one". The typed patterns
in `app.privacy.redaction` do not see these. This module finds them so they can be replaced too.

Pure functions. Nothing here logs or stores text.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Final

_UNITS: Final = {
    "zero": "0", "oh": "0", "o": "0", "nil": "0", "nought": "0",
    "one": "1", "two": "2", "three": "3", "four": "4", "five": "5",
    "six": "6", "seven": "7", "eight": "8", "nine": "9", "niner": "9",
}  # fmt: skip
_TEENS: Final = {
    "ten": "10", "eleven": "11", "twelve": "12", "thirteen": "13", "fourteen": "14",
    "fifteen": "15", "sixteen": "16", "seventeen": "17", "eighteen": "18", "nineteen": "19",
}  # fmt: skip
_TENS: Final = {
    "twenty": "2", "thirty": "3", "forty": "4", "fifty": "5",
    "sixty": "6", "seventy": "7", "eighty": "8", "ninety": "9",
}  # fmt: skip
_REPEATS: Final = {"double": 2, "triple": 3}

_UNIT: Final = "|".join(sorted(_UNITS, key=len, reverse=True))
_TEEN: Final = "|".join(_TEENS)
_TEN: Final = "|".join(_TENS)
# One spoken token: "double five", "forty two", "forty", "fifteen", "seven", or digits as typed ("4", "987").
_TOKEN: Final = (
    rf"(?:(?:double|triple)\s+(?:{_UNIT})"
    rf"|(?:{_TEN})(?:[\s-]+(?:{_UNIT}))?"
    rf"|(?:{_TEEN})"
    rf"|(?:{_UNIT})"
    r"|\d+)"
)
_SEPARATOR: Final = r"(?:\s*[,-]\s*|\s+)"
_RUN: Final = rf"(?<![\w\[])(?:plus\s+)?{_TOKEN}(?:{_SEPARATOR}{_TOKEN})*(?![\w\]])"
# A run of number tokens, optionally after "plus" (a country code). The boundaries keep "one" out of
# "someone".
NUMBER_RUN: Final = re.compile(rf"(?i){_RUN}")
_TOKEN_SPLIT: Final = re.compile(rf"(?i){_TOKEN}")
_SPOKEN_WORD: Final = re.compile(r"(?i)[a-z]")

# A secret named before its value: "my pin is four three two one", "OTP: 5 5 6 6 7 7". Groups: the name, the
# words between, the value.
SPOKEN_CREDENTIAL: Final = re.compile(
    r"(?i)\b(password|passcode|pin|cvv|cvc|otp|(?:security|verification|secret)\s+code|code)\b"
    rf"(\s*(?:is|was|=|:)?\s*)({_RUN})"
)

_LOCAL_ATOM: Final = r"(?:[a-z0-9](?:\s+[a-z0-9]){2,30}|[a-z0-9][a-z0-9_+-]{0,63})"
_LOCAL_JOIN: Final = r"(?:\.|_|-|\s+(?:dot|period|underscore|dash|hyphen)\s+)"
_AT: Final = r"(?:\s+(?:at\s+the\s+rate(?:\s+of)?|at)\s+|\s*@\s*)"
_DOMAIN_DOT: Final = r"(?:\s*\.\s*|\s+dot\s+)"
_TLD: Final = r"(?:com|in|org|net|co|edu|gov|io|ai|info|biz|me|us|uk|app|dev)"
# Everyday words that come before "at" in speech ("look at google dot com", "reach me at..."). One of these
# alone is not taken as the local part of an address, so a web address is not redacted as an e-mail address.
_NOT_LOCAL: Final = (
    r"(?:look|looking|looked|me|us|him|her|them|you|it|here|there|is|was|am|are|be|been|meet|see|arrive|"
    r"arrived|stay|staying|work|working|works|live|living|lives|call|email|mail|write|reach|contact|available|"
    r"good|great|bad|aim|point|shop|shopping|home|sit|wait|waiting|start|starts|open|back|check|login|log|"
    r"sign|signed|registered|online|website|site|page)"
)
# "john dot smith at gmail dot com", "j o h n at the rate yahoo dot co dot in", "asha.rao at gmail.com".
SPOKEN_EMAIL: Final = re.compile(
    rf"(?i)(?<![\w@\[])(?!{_NOT_LOCAL}\s+at\s)(?:{_LOCAL_ATOM})(?:{_LOCAL_JOIN}{_LOCAL_ATOM}){{0,6}}{_AT}"
    rf"(?:[a-z0-9][a-z0-9-]{{0,62}}{_DOMAIN_DOT}){{1,4}}{_TLD}(?![\w])"
)

MIN_SPOKEN_DIGITS: Final = 6
MIN_CREDENTIAL_DIGITS: Final = 3


@dataclass(frozen=True, slots=True)
class SpokenNumber:
    digits: str
    spoken: bool  # at least one word token, or several separate digit tokens


def to_digits(run: str) -> SpokenNumber:
    """The digits a run of number tokens stands for. "double five" is 55 and "forty two" is 42."""
    digits: list[str] = []
    tokens = _TOKEN_SPLIT.findall(run)
    for token in tokens:
        words = token.lower().replace("-", " ").split()
        if words[0] in _REPEATS:
            digits.append(_UNITS[words[1]] * _REPEATS[words[0]])
        elif words[0] in _TENS:
            digits.append(_TENS[words[0]] + (_UNITS[words[1]] if len(words) > 1 else "0"))
        elif words[0] in _TEENS:
            digits.append(_TEENS[words[0]])
        elif words[0] in _UNITS:
            digits.append(_UNITS[words[0]])
        else:
            digits.append(words[0])
    spoken = bool(_SPOKEN_WORD.search(run)) or len(tokens) >= 4
    return SpokenNumber(digits="".join(digits), spoken=spoken)


def luhn_valid(digits: str) -> bool:
    total = 0
    for position, char in enumerate(reversed(digits)):
        value = int(char)
        if position % 2:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def classify_digits(digits: str) -> str | None:
    """The kind of value a spoken number is, or None when it is too short to be one (an amount, a year)."""
    length = len(digits)
    if (
        (length == 10 and digits[0] in "6789")
        or (length == 12 and digits.startswith("91") and digits[2] in "6789")
        or (length == 11 and digits.startswith("0") and digits[1] in "6789")
    ):
        return "PHONE"
    if 13 <= length <= 19 and luhn_valid(digits):
        return "CARD"
    if length == 12 and digits[0] in "23456789":
        return "ID_NUMBER"
    if length >= MIN_SPOKEN_DIGITS:
        return "NUMBER"
    return None
