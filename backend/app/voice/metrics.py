"""Metrics for synthetic-speech detection. Pure functions.

Positive means synthetic (spoof). The equal error rate (EER) is the error rate at the threshold where the
share of real speech flagged as synthetic equals the share of synthetic speech let through: the standard
ASVspoof figure. Rates at the configured step-up and restrict thresholds show what the policy would do.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class RatesAt:
    threshold: float
    real_flagged: float  # false-positive rate: real speech scored at or above the threshold
    synthetic_missed: float  # false-negative rate: synthetic speech scored below it


def rates_at(scores: Sequence[float], labels: Sequence[bool], threshold: float) -> RatesAt:
    """``labels`` is True for synthetic speech."""
    real = [s for s, synthetic in zip(scores, labels, strict=True) if not synthetic]
    fake = [s for s, synthetic in zip(scores, labels, strict=True) if synthetic]
    if not real or not fake:
        raise ValueError("need both real and synthetic examples")
    return RatesAt(
        threshold=threshold,
        real_flagged=sum(s >= threshold for s in real) / len(real),
        synthetic_missed=sum(s < threshold for s in fake) / len(fake),
    )


def equal_error_rate(scores: Sequence[float], labels: Sequence[bool]) -> tuple[float, float]:
    """(EER, threshold). Scans every observed score as a threshold and takes the closest crossing."""
    best: tuple[float, float, float] | None = None  # gap, eer, threshold
    for threshold in sorted(set(scores)) + [float("inf")]:
        rates = rates_at(scores, labels, threshold)
        gap = abs(rates.real_flagged - rates.synthetic_missed)
        eer = (rates.real_flagged + rates.synthetic_missed) / 2
        if best is None or gap < best[0]:
            best = (gap, eer, threshold)
    assert best is not None
    return round(best[1], 4), best[2]
