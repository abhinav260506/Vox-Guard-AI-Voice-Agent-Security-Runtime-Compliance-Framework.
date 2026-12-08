"""Detector protocol, registry and the detection pipeline (REQ-11). Pure functions.

A new detector is added by implementing ``name`` and ``detect`` and registering it. Fusion accepts any
component, so the pipeline does not change when a detector is added. A detector failure is not caught here:
the caller decides what a failure means (fail closed in the enforcement path, Phase 10).
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Protocol

from app.detection.classifier import ClassifierDetector, TfidfLogisticModel
from app.detection.fusion import DEFAULT_WEIGHTS, FusionConfig, fuse
from app.detection.normaliser import NormalisedText, normalise
from app.detection.results import Component, Detection
from app.detection.rules import RulesDetector
from app.detection.semantic import SemanticSimilarityDetector


class Detector(Protocol):
    name: str

    def detect(self, text: NormalisedText) -> Component: ...


class DetectorRegistry:
    def __init__(self, detectors: Iterable[Detector] = ()) -> None:
        self._detectors: dict[str, Detector] = {}
        for detector in detectors:
            self.register(detector)

    def register(self, detector: Detector) -> None:
        name = detector.name
        if not isinstance(name, str) or not name:
            raise ValueError("a detector needs a non-empty name")
        if name in self._detectors:
            raise ValueError(f"a detector named {name} is already registered")
        self._detectors[name] = detector

    def detectors(self) -> tuple[Detector, ...]:
        return tuple(self._detectors.values())


class DetectionPipeline:
    def __init__(self, registry: DetectorRegistry, config: FusionConfig) -> None:
        self._registry = registry
        self._config = config

    def analyse(self, text: str, *, context: Component | None = None) -> Detection:
        """Normalise once, run every registered detector, then fuse. ``context`` is the session component."""
        normalised = normalise(text)
        components = [detector.detect(normalised) for detector in self._registry.detectors()]
        if context is not None:
            components.append(context)
        return fuse(components, self._config)

    def fuse(self, components: list[Component]) -> Detection:
        """Fuse components produced outside the registry (the agent-reply invariants) with this config."""
        return fuse(components, self._config)


def build_default_pipeline(model: TfidfLogisticModel) -> DetectionPipeline:
    registry = DetectorRegistry(
        [
            RulesDetector(),
            ClassifierDetector(model),
            SemanticSimilarityDetector(model),
        ]
    )
    weights = {**DEFAULT_WEIGHTS, **model.fusion_weights}
    return DetectionPipeline(registry, FusionConfig(threshold=model.fusion_threshold, weights=weights))
