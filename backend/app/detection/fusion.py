"""Fusion of detector components into one detection (REQ-09, REQ-10). Pure functions.

Each component is weighted, and the fused confidence is the largest weighted value. Raising any component's
value cannot lower the confidence, so a stronger signal never makes a message look safer. Weights and the
threshold come from configuration or the model file. The training script tunes the threshold on the dev split
only.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Final

from app.core.taxonomy import BENIGN
from app.detection.results import Component, Detection

DEFAULT_WEIGHTS: Final[Mapping[str, float]] = {"rules": 1.0, "ml": 1.0, "semantic": 0.8, "context": 0.5}
DEFAULT_COMPONENT_WEIGHT: Final = 1.0
FALLBACK_CATEGORY: Final = "SUSPICIOUS_PATTERN"
_SEVERITY_BANDS: Final = ((0.9, "CRITICAL"), (0.75, "HIGH"), (0.5, "MEDIUM"), (0.0, "LOW"))


@dataclass(frozen=True, slots=True)
class FusionConfig:
    threshold: float
    weights: Mapping[str, float] = field(default_factory=lambda: dict(DEFAULT_WEIGHTS))
    default_weight: float = DEFAULT_COMPONENT_WEIGHT

    def __post_init__(self) -> None:
        if not 0.0 < self.threshold < 1.0:
            raise ValueError("the fusion threshold must be within (0, 1)")
        if not 0.0 <= self.default_weight <= 1.0:
            raise ValueError("the default component weight must be within [0, 1]")
        for name, weight in self.weights.items():
            if not 0.0 <= weight <= 1.0:
                raise ValueError(f"the weight for {name} must be within [0, 1]")

    def weight_for(self, name: str) -> float:
        return self.weights.get(name, self.default_weight)


def severity_for(confidence: float) -> str:
    """Map a fused confidence to a severity band. The bands are fixed so results compare across runs."""
    for floor, severity in _SEVERITY_BANDS:
        if confidence >= floor:
            return severity
    return "LOW"


def _strongest_category(components: Sequence[Component], scores: Sequence[float]) -> str:
    """Category of the highest weighted component that names one. Ties go to the component seen first."""
    for index in sorted(range(len(components)), key=lambda i: (-scores[i], i)):
        category = components[index].category
        if category is not None and scores[index] > 0.0:
            return category
    return FALLBACK_CATEGORY


def _explain(weighted: Sequence[tuple[Component, float]]) -> str:
    """Component names, values and weights only. Component explanations are not copied into the result."""
    if not weighted:
        return "no component reported"
    return "; ".join(
        f"{component.name} {component.value:.2f} (weight {weight:.2f})" for component, weight in weighted
    )


def fuse(components: Sequence[Component], config: FusionConfig) -> Detection:
    weighted = [(component, config.weight_for(component.name)) for component in components]
    scores = [weight * component.value for component, weight in weighted]
    confidence = max(scores, default=0.0)
    is_malicious = confidence >= config.threshold
    if is_malicious:
        category = _strongest_category(components, scores)
        severity = severity_for(confidence)
    else:
        category, severity = BENIGN, "LOW"
    return Detection(
        category=category,
        confidence=min(1.0, confidence),
        severity=severity,
        is_malicious=is_malicious,
        components=tuple(components),
        explanation=_explain(weighted),
    )
