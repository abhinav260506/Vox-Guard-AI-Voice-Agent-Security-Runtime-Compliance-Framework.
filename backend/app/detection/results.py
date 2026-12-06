"""Result types passed between detectors, fusion, the monitoring engine and the database.

Every value here is a number, a category, a rule ID or a templated sentence. None of them
carries message content.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

from app.core.taxonomy import BENIGN, MODEL_TYPES, SEVERITIES, THREAT_CATEGORIES


@dataclass(frozen=True, slots=True)
class Component:
    """One detector's view of a message.

    ``value`` is the detector's confidence in [0, 1] that the text is malicious. It is not the probability
    that an attack succeeds, and the documentation and the user interface must not describe it that way.
    """

    name: str
    value: float
    mode: str
    category: str | None = None
    rule_ids: tuple[str, ...] = ()
    explanation: str = ""

    def __post_init__(self) -> None:
        if not self.name:
            raise ValueError("a detector component needs a name")
        if self.mode not in MODEL_TYPES:
            raise ValueError("a component names an unknown model type")
        if math.isnan(self.value) or not 0.0 <= self.value <= 1.0:
            raise ValueError("a component value must be within [0, 1]")
        if self.category is not None and self.category not in THREAT_CATEGORIES:
            raise ValueError("a component names an unknown threat category")


@dataclass(frozen=True, slots=True)
class Detection:
    """The fused outcome for one message."""

    category: str
    confidence: float
    severity: str
    is_malicious: bool
    components: tuple[Component, ...]
    explanation: str

    def __post_init__(self) -> None:
        if self.category not in (*THREAT_CATEGORIES, BENIGN):
            raise ValueError("a detection names an unknown category")
        if self.severity not in SEVERITIES:
            raise ValueError("a detection names an unknown severity")
        if math.isnan(self.confidence) or not 0.0 <= self.confidence <= 1.0:
            raise ValueError("detection confidence must be within [0, 1]")

    @property
    def rule_ids(self) -> tuple[str, ...]:
        return tuple(sorted({rule_id for component in self.components for rule_id in component.rule_ids}))
