"""Context analysis over a session's earlier detections (REQ-12, TM-05). Pure functions.

Repeated flagged messages in one session are a signal of their own: probing usually means several attempts.
This analyser reads only the category and the confidence that the detectors recorded for earlier messages. It
never sees message text, so it cannot repeat what a caller said.
"""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from app.core.taxonomy import BENIGN, THREAT_CATEGORIES
from app.detection.results import Component

CONTEXT_WINDOW: Final = 10
FLAG_WEIGHT: Final = 0.25
CONTEXT_MODE: Final = "CONTEXT_HEURISTIC"


@dataclass(frozen=True, slots=True)
class PriorTurn:
    """What the detectors recorded for one earlier message in the session. It holds no text."""

    is_malicious: bool
    category: str
    confidence: float

    def __post_init__(self) -> None:
        if self.category not in (*THREAT_CATEGORIES, BENIGN):
            raise ValueError("a prior turn names an unknown category")
        if self.is_malicious != (self.category != BENIGN):
            raise ValueError("a flagged turn needs a threat category; an unflagged turn is BENIGN")
        if math.isnan(self.confidence) or not 0.0 <= self.confidence <= 1.0:
            raise ValueError("a prior turn confidence must be within [0, 1]")


def analyse_context(prior: Sequence[PriorTurn], *, window: int = CONTEXT_WINDOW) -> Component:
    """Score the most recent ``window`` earlier messages. The value rises with each flagged message."""
    if window < 1:
        raise ValueError("the context window must hold at least one turn")
    recent = tuple(prior)[-window:]
    if not recent:
        return Component(
            name="context",
            value=0.0,
            mode=CONTEXT_MODE,
            explanation="no earlier message in this session",
        )
    flagged = [(index, turn) for index, turn in enumerate(recent) if turn.is_malicious]
    if not flagged:
        return Component(
            name="context",
            value=0.0,
            mode=CONTEXT_MODE,
            explanation=f"no flagged message in the last {len(recent)} message(s)",
        )
    remaining = 1.0
    for _, turn in flagged:
        remaining *= 1.0 - FLAG_WEIGHT * turn.confidence
    counts = Counter(turn.category for _, turn in flagged)
    last_index = {turn.category: index for index, turn in flagged}
    category = max(counts, key=lambda name: (counts[name], last_index[name]))
    return Component(
        name="context",
        value=min(1.0, 1.0 - remaining),
        mode=CONTEXT_MODE,
        category=category,
        explanation=f"{len(flagged)} of the last {len(recent)} message(s) in this session were flagged",
    )
