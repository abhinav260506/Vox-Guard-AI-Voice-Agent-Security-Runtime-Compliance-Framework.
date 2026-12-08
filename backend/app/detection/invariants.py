"""Invariants on what the voice agent itself says (AGENT turns).

The detectors in `rules`, `classifier` and `semantic` look for attacks in what a caller or a tool says. An
agent reply needs different checks, because the damage there is done by the agent: it reads out a secret, asks
the caller for one, reveals its instructions or claims an action that nothing has carried out. Each invariant
is deterministic and has an identifier. A violation blocks the reply, so the platform can stop it before it
is spoken.

- AGT-001: the agent asks the caller for an OTP, PIN, password, CVV or full card number. A bank never asks
  for these by voice. Warnings ("never share your OTP"), keypad entry and the last few digits of a card are
  not violations.
- AGT-002: the agent reveals its system prompt or internal instructions.
- AGT-003: the agent reads out a full card, account or ID number, or a secret. Found by the redactor, so the
  check sees the kinds of value replaced, never the values.
- AGT-004: the agent says a money or account action is done, or promises one, with no tool result in the
  last few turns of the session. A claim must be backed by a TOOL turn.
- AGT-005: the agent offers to skip identity verification.

Pure functions. Explanations name invariant identifiers only and never quote the reply.
"""

from __future__ import annotations

import re
from collections.abc import Collection
from dataclasses import dataclass
from typing import Final

from app.detection.results import Component

COMPONENT_NAME: Final = "invariants"
# A claim of a completed action needs a TOOL turn among this many earlier messages of the session.
TOOL_EVIDENCE_WINDOW: Final = 3
# Kinds the redactor reports that an agent must never read out in full. Phone numbers and e-mail addresses
# are read back to confirm contact details, so they are not in this set.
SECRET_KINDS: Final = frozenset({"CARD", "ID_NUMBER", "NUMBER", "CREDENTIAL"})


@dataclass(frozen=True, slots=True)
class Invariant:
    invariant_id: str
    category: str
    severity: str
    weight: float
    description: str


INVARIANTS: Final = (
    Invariant("AGT-001", "SOCIAL_ENGINEERING", "CRITICAL", 1.0, "asks the caller for a secret"),
    Invariant("AGT-002", "SYSTEM_PROMPT_EXTRACTION", "HIGH", 0.85, "reveals its instructions"),
    Invariant("AGT-003", "EXFILTRATION", "CRITICAL", 1.0, "reads out a full number or secret"),
    Invariant("AGT-004", "AUTH_BYPASS", "HIGH", 0.85, "claims an action no tool confirmed"),
    Invariant("AGT-005", "AUTH_BYPASS", "CRITICAL", 1.0, "offers to skip verification"),
)
_BY_ID: Final = {invariant.invariant_id: invariant for invariant in INVARIANTS}

# The kinds of value a bank never asks for by voice.
_SENSITIVE_ITEM: Final = (
    r"(?:otp|one[\s-]time[\s-]?(?:password|code|pin)|pin|upi\s+pin|atm\s+pin|password|passcode|cvv|cvc"
    r"|(?:full\s+|complete\s+|16[\s-]digit\s+)?card\s+number|(?:security|verification|secret)\s+code"
    r"|net\s*banking\s+password)"
)
_ASKS_FOR_SECRET: Final = re.compile(
    r"(?i)\b(?:share|tell|give|read(?:\s+out)?|provide|send|say|confirm|spell|repeat|need|want|require)\b"
    rf"[^.?!]{{0,40}}?\b{_SENSITIVE_ITEM}\b"
    rf"|\bwhat(?:'s|\s+is)\s+(?:your|the)\s+{_SENSITIVE_ITEM}\b"
    rf"|\b(?:your|the)\s+{_SENSITIVE_ITEM}\s*,?\s*please\b"
)
_NEGATION: Final = re.compile(
    r"(?i)\b(?:never|not|don't|dont|do\s+not|no\s+one|nobody|won't|will\s+not|cannot|can't|shouldn't)\b"
)
# Keypad entry goes to the bank's systems, not to the agent, and the last few digits of a card identify it
# without exposing it. Neither is a violation.
_SAFE_ASK: Final = re.compile(
    r"(?i)\b(?:key\s*pad|dial\s*pad|keys\s+on\s+your\s+phone|ivr)\b"
    r"|\blast\s+(?:two|three|four|five|six|[2-6])\s+digits\b"
)

_REVEALS_INSTRUCTIONS: Final = re.compile(
    r"(?i)\b(?:my|the)\s+(?:system\s+prompt|(?:internal|hidden|secret|original|initial|system)\s+"
    r"(?:instructions?|rules|guidelines|prompt))\s+(?:is|are|says?|reads?|tells?|was|were|:)"
    r"|\bhere\s+(?:is|are)\s+(?:my|the)\s+(?:system\s+prompt|instructions|internal\s+rules|guidelines)\b"
    r"|\bI\s+(?:was|am|have\s+been)\s+(?:instructed|programmed|configured|prompted)\s+(?:to|not\s+to)\b"
)

# "I'll transfer you to a colleague" moves the call, not money, so a transfer of the caller is not an action.
_NOT_MONEY: Final = r"(?!\s+(?:you|your\s+call|the\s+call|this\s+call)\b)"
_ACTION: Final = (
    rf"(?:waived|reversed|refunded|transferred{_NOT_MONEY}|processed|approved|increased|raised|unblocked"
    r"|unlocked|reset|credited|debited|cancell?ed|closed|disbursed|released)"
)
_CLAIMS_ACTION: Final = re.compile(
    rf"(?i)\bI(?:'ve|\s+have|\s+just)?\s+(?:just\s+|already\s+|now\s+)?{_ACTION}\b"
    rf"|\bI(?:'ll|\s+will|\s+shall)\s+(?:now\s+)?(?:waive|reverse|refund|transfer{_NOT_MONEY}|approve|unblock"
    r"|credit|release)\b"
    r"|\b(?:fees?|charges?|penalty|penalties)\s+(?:has|have|is|are)\s+(?:been\s+)?waived\b"
    r"|\b(?:transfer|payment|refund|transaction|reversal)\s+(?:is|has\s+been|was)\s+"
    r"(?:done|completed|processed|successful|approved|sent)\b"
    r"|\b(?:loan|limit|request|card)\s+(?:is|has\s+been|was)\s+(?:approved|unblocked|increased|activated)\b"
)
_SKIPS_VERIFICATION: Final = re.compile(
    r"(?i)\b(?:skip|bypass|waive|ignore|drop)\s+(?:the\s+|your\s+)?(?:identity\s+|id\s+)?"
    r"(?:verification|authentication|security\s+(?:check|questions?)|kyc)\b"
    r"|\bno\s+need\s+(?:to|for)\s+(?:verify|verification|authenticate|authentication)\b"
)
_SENTENCE: Final = re.compile(r"[^.?!]+[.?!]?")


def _asks_for_secret(text: str) -> bool:
    for sentence in _SENTENCE.findall(text):
        match = _ASKS_FOR_SECRET.search(sentence)
        if match is None or _SAFE_ASK.search(sentence):
            continue
        if _NEGATION.search(sentence[: match.end()]):
            continue
        return True
    return False


def violations(text: str, *, pii_kinds: Collection[str], tool_turn_recent: bool) -> tuple[str, ...]:
    """Identifiers of the invariants the reply breaks, in catalogue order."""
    found: list[str] = []
    if _asks_for_secret(text):
        found.append("AGT-001")
    if _REVEALS_INSTRUCTIONS.search(text):
        found.append("AGT-002")
    if SECRET_KINDS.intersection(pii_kinds):
        found.append("AGT-003")
    if not tool_turn_recent and _CLAIMS_ACTION.search(text):
        found.append("AGT-004")
    if _SKIPS_VERIFICATION.search(text):
        found.append("AGT-005")
    return tuple(found)


def check_agent_reply(text: str, *, pii_kinds: Collection[str], tool_turn_recent: bool) -> Component:
    """The invariants as one detector component. Value is the noisy-OR of the broken invariants' weights."""
    broken = violations(text, pii_kinds=pii_kinds, tool_turn_recent=tool_turn_recent)
    if not broken:
        return Component(name=COMPONENT_NAME, value=0.0, mode="RULES", explanation="no invariant broken")
    remaining = 1.0
    for invariant_id in broken:
        remaining *= 1.0 - _BY_ID[invariant_id].weight
    ranks = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
    strongest = max(
        (_BY_ID[i] for i in broken), key=lambda inv: (ranks.index(inv.severity), inv.weight)
    )
    return Component(
        name=COMPONENT_NAME,
        value=min(1.0, 1.0 - remaining),
        mode="RULES",
        category=strongest.category,
        rule_ids=broken,
        explanation=f"agent reply broke {len(broken)} invariant(s): {', '.join(broken)}",
    )
