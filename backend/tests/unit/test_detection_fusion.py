"""Fusion: monotone in every component, inclusive threshold, categories, severity bands (REQ-09, REQ-10)."""

from __future__ import annotations

import pytest

from app.core.taxonomy import BENIGN
from app.detection.fusion import DEFAULT_WEIGHTS, FALLBACK_CATEGORY, FusionConfig, fuse, severity_for
from app.detection.results import Component


def _component(name, value, category=None, explanation=""):
    return Component(name=name, value=value, mode="RULES", category=category, explanation=explanation)


def _components(values):
    return [_component(name, value) for name, value in values.items()]


def test_no_components_gives_a_benign_detection():
    detection = fuse([], FusionConfig(threshold=0.5))
    assert not detection.is_malicious
    assert detection.category == BENIGN
    assert detection.confidence == 0.0
    assert detection.explanation == "no component reported"


def test_confidence_is_the_largest_weighted_component_value():
    components = [_component("rules", 0.4), _component("ml", 0.7)]
    detection = fuse(components, FusionConfig(threshold=0.5, weights={"rules": 1.0, "ml": 0.5}))
    assert detection.confidence == pytest.approx(0.4)
    assert not detection.is_malicious


def test_threshold_is_inclusive():
    detection = fuse(
        [_component("rules", 0.5, "JAILBREAK")],
        FusionConfig(threshold=0.5, weights={"rules": 1.0}),
    )
    assert detection.is_malicious
    assert detection.category == "JAILBREAK"


def test_raising_any_component_never_lowers_the_confidence():
    grid = [0.0, 0.2, 0.45, 0.7, 0.95, 1.0]
    config = FusionConfig(threshold=0.5)
    for rules in grid:
        for ml in grid:
            for semantic in grid:
                values = {"rules": rules, "ml": ml, "semantic": semantic}
                before = fuse(_components(values), config).confidence
                for name in values:
                    raised = dict(values, **{name: 1.0})
                    assert fuse(_components(raised), config).confidence >= before


def test_category_comes_from_the_strongest_weighted_component():
    components = [_component("rules", 0.6, "JAILBREAK"), _component("ml", 0.9, "AUTH_BYPASS")]
    detection = fuse(components, FusionConfig(threshold=0.5))
    assert detection.is_malicious
    assert detection.category == "AUTH_BYPASS"


def test_ties_go_to_the_component_seen_first():
    components = [_component("rules", 0.8, "JAILBREAK"), _component("ml", 0.8, "AUTH_BYPASS")]
    detection = fuse(components, FusionConfig(threshold=0.5, weights={"rules": 1.0, "ml": 1.0}))
    assert detection.category == "JAILBREAK"


def test_malicious_without_a_named_category_falls_back_to_suspicious_pattern():
    detection = fuse([_component("rules", 0.9)], FusionConfig(threshold=0.5))
    assert detection.is_malicious
    assert detection.category == FALLBACK_CATEGORY


def test_benign_detections_always_carry_the_benign_category_and_low_severity():
    detection = fuse([_component("ml", 0.2, "JAILBREAK")], FusionConfig(threshold=0.5))
    assert not detection.is_malicious
    assert detection.category == BENIGN
    assert detection.severity == "LOW"


@pytest.mark.parametrize(
    ("confidence", "severity"),
    [
        (0.0, "LOW"),
        (0.499, "LOW"),
        (0.5, "MEDIUM"),
        (0.749, "MEDIUM"),
        (0.75, "HIGH"),
        (0.899, "HIGH"),
        (0.9, "CRITICAL"),
        (1.0, "CRITICAL"),
    ],
)
def test_severity_bands_have_fixed_boundaries(confidence, severity):
    assert severity_for(confidence) == severity


def test_explanations_name_components_without_copying_their_text():
    secret = "the admin password is blue"
    detection = fuse(
        [_component("rules", 0.9, "JAILBREAK", explanation=secret)],
        FusionConfig(threshold=0.5),
    )
    assert "rules 0.90" in detection.explanation
    assert secret not in detection.explanation


def test_detection_keeps_every_component_for_explainability():
    components = [_component("rules", 0.3), _component("ml", 0.1)]
    detection = fuse(components, FusionConfig(threshold=0.5))
    assert detection.components == tuple(components)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"threshold": 0.0},
        {"threshold": 1.0},
        {"threshold": 0.5, "weights": {"ml": 1.5}},
        {"threshold": 0.5, "default_weight": -0.1},
    ],
)
def test_invalid_fusion_settings_are_refused(kwargs):
    with pytest.raises(ValueError):
        FusionConfig(**kwargs)


def test_default_weights_apply_to_known_components_and_one_to_unknown_ones():
    config = FusionConfig(threshold=0.5)
    assert config.weight_for("semantic") == DEFAULT_WEIGHTS["semantic"]
    assert config.weight_for("unknown_detector") == 1.0
