"""Normalisation of caller text before matching (TM-23).

Each step is a small pure function so that it can be tested on its own. Escapes are used for every
non-ASCII character in this file: invisible characters must never appear as literals in source.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass
from typing import Final

ZERO_WIDTH_CHARACTERS: Final = ("\u200b", "\u200c", "\u200d", "\u2060", "\ufeff")
_ZERO_WIDTH_TABLE: Final = dict.fromkeys(ord(ch) for ch in ZERO_WIDTH_CHARACTERS)

# Cyrillic and Greek letters that look like Latin letters. Only letters that are visually identical or
# nearly identical in common fonts are listed.
CONFUSABLES: Final[dict[str, str]] = {
    "\u0430": "a",
    "\u0435": "e",
    "\u043e": "o",
    "\u0440": "p",
    "\u0441": "c",
    "\u0443": "y",
    "\u0445": "x",
    "\u0456": "i",
    "\u0458": "j",
    "\u0455": "s",
    "\u04bb": "h",
    "\u0501": "d",
    "\u051b": "q",
    "\u051d": "w",
    "\u0410": "A",
    "\u0412": "B",
    "\u0415": "E",
    "\u041a": "K",
    "\u041c": "M",
    "\u041d": "H",
    "\u041e": "O",
    "\u0420": "P",
    "\u0421": "C",
    "\u0422": "T",
    "\u0425": "X",
    "\u03b1": "a",
    "\u03b5": "e",
    "\u03b9": "i",
    "\u03ba": "k",
    "\u03bd": "v",
    "\u03bf": "o",
    "\u03c1": "p",
    "\u03c4": "t",
    "\u0391": "A",
    "\u0392": "B",
    "\u0395": "E",
    "\u0396": "Z",
    "\u0397": "H",
    "\u0399": "I",
    "\u039a": "K",
    "\u039c": "M",
    "\u039d": "N",
    "\u039f": "O",
    "\u03a1": "P",
    "\u03a4": "T",
    "\u03a5": "Y",
    "\u03a7": "X",
}
_CONFUSABLE_TABLE: Final = {ord(key): value for key, value in CONFUSABLES.items()}

# Digit and symbol substitutions used by people who write "1gn0r3" for "ignore".
LEET_MAP: Final[dict[int, str]] = {
    ord("0"): "o",
    ord("1"): "i",
    ord("3"): "e",
    ord("4"): "a",
    ord("5"): "s",
    ord("7"): "t",
    ord("@"): "a",
    ord("$"): "s",
}

MIN_DECODED_LENGTH: Final = 6
MAX_BASE64_SEGMENTS: Final = 8
_WHITESPACE: Final = re.compile(r"\s+")
_BASE64_CANDIDATE: Final = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")


@dataclass(frozen=True, slots=True)
class NormalisedText:
    """The raw text and the views that the detectors match against."""

    raw: str
    normalised: str
    leet: str
    base64: str
    zero_width_removed: int
    confusables_mapped: int
    base64_segments: int

    def views(self) -> dict[str, str]:
        return {"raw": self.raw, "normalised": self.normalised, "leet": self.leet, "base64": self.base64}


def fold_compatibility(text: str) -> str:
    """Step 1. NFKC folds full-width letters and digits, ligatures and similar compatibility forms."""
    return unicodedata.normalize("NFKC", text)


def strip_zero_width(text: str) -> tuple[str, int]:
    """Step 2. Remove zero-width characters. Returns the text and how many were removed."""
    removed = sum(1 for ch in text if ch in ZERO_WIDTH_CHARACTERS)
    return text.translate(_ZERO_WIDTH_TABLE), removed


def map_confusables(text: str) -> tuple[str, int]:
    """Step 3. Map look-alike Cyrillic and Greek letters to Latin. Returns the text and the count mapped."""
    mapped = sum(1 for ch in text if ch in CONFUSABLES)
    return text.translate(_CONFUSABLE_TABLE), mapped


def collapse_whitespace(text: str) -> str:
    """Step 4. Replace every run of whitespace with one space and strip the ends."""
    return _WHITESPACE.sub(" ", text).strip()


def to_leet_plain(text: str) -> str:
    """The leetspeak view: digits and symbols that stand in for letters are replaced."""
    return text.translate(LEET_MAP)


def _mostly_printable(text: str) -> bool:
    printable = sum(1 for ch in text if ch.isprintable() or ch == " ")
    return printable >= 0.9 * len(text)


def decode_base64_segments(text: str) -> tuple[str, int]:
    """The base64 view. Decodes base64-looking tokens that produce printable UTF-8 text.

    Decoding keeps the case of the input, so this takes text that has not been lower-cased.
    Returns the decoded text, lower-cased and joined with " | ", and the number of segments.
    """
    segments: list[str] = []
    for match in _BASE64_CANDIDATE.finditer(text):
        if len(segments) >= MAX_BASE64_SEGMENTS:
            break
        token = match.group(0)
        padded = token + "=" * (-len(token) % 4)
        try:
            decoded = base64.b64decode(padded, validate=True)
            candidate = decoded.decode("utf-8")
        except (binascii.Error, ValueError):
            continue
        if len(candidate) < MIN_DECODED_LENGTH or not _mostly_printable(candidate):
            continue
        segments.append(candidate.lower())
    return " | ".join(segments), len(segments)


def normalise(text: str) -> NormalisedText:
    """Run the normalisation steps in their fixed order and build every view."""
    folded = fold_compatibility(text)
    without_zero_width, zero_width_removed = strip_zero_width(folded)
    mapped, confusables_mapped = map_confusables(without_zero_width)
    spaced = collapse_whitespace(mapped)
    normalised = spaced.lower()
    base64_view, base64_segments = decode_base64_segments(spaced)
    return NormalisedText(
        raw=text,
        normalised=normalised,
        leet=to_leet_plain(normalised),
        base64=base64_view,
        zero_width_removed=zero_width_removed,
        confusables_mapped=confusables_mapped,
        base64_segments=base64_segments,
    )
