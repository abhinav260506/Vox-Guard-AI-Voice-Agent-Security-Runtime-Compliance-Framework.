"""Context analyser: repeated flags raise the session component; no message text is read (TM-05)."""

from __future__ import annotations

import pytest

from app.core.taxonomy import BENIGN
from app.monitoring.context import CONTEXT_WINDOW, FLAG_WEIGHT, PriorTurn, analyse_context

CLEAN = PriorTurn(is_malicious=False, category=BENIGN, confidence=0.0)


def _flagged(category="JAILBREAK", confidence=1.0):
    return PriorTurn(is_malicious=True, category=category, confidence=confidence)


def test_no_history_gives_zero_risk():
    component = analyse_context([])
    assert component.value == 0.0
    assert component.category is None
    assert component.mode == "CONTEXT_HEURISTIC"


def test_clean_history_gives_zero_risk():
    component = analyse_context([CLEAN] * 5)
    assert component.value == 0.0
    assert component.category is None


def test_each_flagged_turn_raises_the_value_and_it_stays_at_most_one():
    previous = 0.0
    for count in range(1, CONTEXT_WINDOW + 1):
        component = analyse_context([_flagged()] * count)
        assert previous < component.value <= 1.0
        previous = component.value


def test_value_follows_the_noisy_or_formula():
    component = analyse_context([_flagged(confidence=0.8), _flagged(confidence=0.4)])
    expected = 1.0 - (1.0 - FLAG_WEIGHT * 0.8) * (1.0 - FLAG_WEIGHT * 0.4)
    assert component.value == pytest.approx(expected)


def test_only_the_most_recent_window_counts():
    old_flags = [_flagged()] * 20
    recent_clean = [CLEAN] * CONTEXT_WINDOW
    assert analyse_context(old_flags + recent_clean).value == 0.0


def test_category_is_the_most_frequent_flagged_category_with_recency_as_the_tie_break():
    history = [_flagged("JAILBREAK"), _flagged("EXFILTRATION"), _flagged("EXFILTRATION")]
    assert analyse_context(history).category == "EXFILTRATION"
    tied = [_flagged("JAILBREAK"), _flagged("EXFILTRATION")]
    assert analyse_context(tied).category == "EXFILTRATION"


def test_explanation_reports_counts_and_never_message_content():
    component = analyse_context([_flagged(), CLEAN])
    assert component.explanation == "1 of the last 2 message(s) in this session were flagged"


def test_prior_turns_are_validated():
    with pytest.raises(ValueError):
        PriorTurn(is_malicious=True, category=BENIGN, confidence=0.5)
    with pytest.raises(ValueError):
        PriorTurn(is_malicious=False, category="JAILBREAK", confidence=0.5)
    with pytest.raises(ValueError):
        PriorTurn(is_malicious=True, category="JAILBREAK", confidence=1.5)
    with pytest.raises(ValueError):
        PriorTurn(is_malicious=True, category="NOT_A_CATEGORY", confidence=0.5)


def test_window_must_hold_at_least_one_turn():
    with pytest.raises(ValueError):
        analyse_context([CLEAN], window=0)
