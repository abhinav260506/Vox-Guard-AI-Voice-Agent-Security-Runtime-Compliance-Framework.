"""TF-IDF logistic-regression classifier, inference only (REQ-07, TM-23, TM-24, TM-25).

Weights are read from JSON. The runtime needs neither scikit-learn nor numpy, and nothing is unpickled. The
training script (scripts/train_detector.py) writes the file and checks that this code reproduces the
scores that the script computes from the fitted weights on the dev split.

The classifier scores two views of a message: the normalised text and, when it decodes to printable text,
the base64 view. The larger malicious score wins, so an encoded payload is not hidden from the model.
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from app.core.taxonomy import BENIGN, CLASSIFIER_CLASSES, THREAT_CATEGORIES
from app.detection.normaliser import NormalisedText
from app.detection.results import Component

FORMAT_VERSION: Final = 1
MODEL_TYPE: Final = "TFIDF_LR"
TOKEN_PATTERN: Final = re.compile(r"[a-z0-9']+")
NGRAM_RANGE: Final = (1, 2)


def tokenize(text: str) -> list[str]:
    """Tokens made of lower-case letters, digits and apostrophes. The input must already be normalised."""
    return TOKEN_PATTERN.findall(text)


def features(text: str) -> list[str]:
    """Unigrams and bigrams, in the form scikit-learn produces for ``ngram_range=(1, 2)``."""
    tokens = tokenize(text)
    grams = list(tokens)
    grams.extend(f"{left} {right}" for left, right in zip(tokens, tokens[1:], strict=False))
    return grams


@dataclass(frozen=True, slots=True)
class TfidfLogisticModel:
    model_name: str
    version: str
    vocabulary: Mapping[str, int]
    idf: tuple[float, ...]
    classes: tuple[str, ...]
    coef: tuple[tuple[float, ...], ...]
    intercept: tuple[float, ...]
    sublinear_tf: bool
    fusion_threshold: float
    fusion_weights: Mapping[str, float]
    metadata: Mapping[str, Any]

    def vectorise(self, normalised_text: str) -> dict[int, float]:
        """TF-IDF vector as {feature index: value}, L2-normalised. Empty when no feature is known."""
        counts: dict[int, int] = {}
        for gram in features(normalised_text):
            index = self.vocabulary.get(gram)
            if index is not None:
                counts[index] = counts.get(index, 0) + 1
        weights: dict[int, float] = {}
        for index, count in counts.items():
            term = 1.0 + math.log(count) if self.sublinear_tf else float(count)
            weights[index] = term * self.idf[index]
        norm = math.sqrt(sum(value * value for value in weights.values()))
        if norm == 0.0:
            return {}
        return {index: value / norm for index, value in weights.items()}

    def class_scores(self, normalised_text: str) -> dict[str, float]:
        """Softmax over the class logits. These are model scores, not probabilities of attack success."""
        vector = self.vectorise(normalised_text)
        logits: list[float] = []
        for class_index, row in enumerate(self.coef):
            total = self.intercept[class_index]
            for index, value in vector.items():
                total += row[index] * value
            logits.append(total)
        peak = max(logits)
        exps = [math.exp(logit - peak) for logit in logits]
        total = sum(exps)
        return {name: exp / total for name, exp in zip(self.classes, exps, strict=True)}


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def model_from_dict(data: Mapping[str, Any]) -> TfidfLogisticModel:
    """Build a model from parsed JSON. Refuses any document that does not match this code exactly."""
    _require(data.get("format_version") == FORMAT_VERSION, "unsupported model format version")
    _require(data.get("model_type") == MODEL_TYPE, "model_type is not TFIDF_LR")
    tokenizer = data.get("tokenizer", {})
    _require(
        tokenizer.get("pattern") == TOKEN_PATTERN.pattern
        and tuple(tokenizer.get("ngram_range", ())) == NGRAM_RANGE,
        "tokenizer settings differ from the code",
    )
    classes = tuple(str(name) for name in data["classes"])
    _require(
        len(classes) == len(CLASSIFIER_CLASSES) and set(classes) == set(CLASSIFIER_CLASSES),
        "classes differ from the threat taxonomy",
    )
    vocabulary = {str(token): int(index) for token, index in data["vocabulary"].items()}
    _require(sorted(vocabulary.values()) == list(range(len(vocabulary))), "vocabulary indices must be 0..n-1")
    idf = tuple(float(value) for value in data["idf"])
    _require(len(idf) == len(vocabulary), "idf length differs from the vocabulary")
    coef = tuple(tuple(float(value) for value in row) for row in data["coef"])
    _require(
        len(coef) == len(classes) and all(len(row) == len(idf) for row in coef),
        "coefficient shape differs from classes by features",
    )
    intercept = tuple(float(value) for value in data["intercept"])
    _require(len(intercept) == len(classes), "intercept length differs from the classes")
    fusion = data["fusion"]
    threshold = float(fusion["threshold"])
    _require(0.0 < threshold < 1.0, "fusion threshold must be within (0, 1)")
    weights = {str(name): float(value) for name, value in fusion.get("weights", {}).items()}
    return TfidfLogisticModel(
        model_name=str(data["model_name"]),
        version=str(data["version"]),
        vocabulary=vocabulary,
        idf=idf,
        classes=classes,
        coef=coef,
        intercept=intercept,
        sublinear_tf=bool(data.get("sublinear_tf", True)),
        fusion_threshold=threshold,
        fusion_weights=weights,
        metadata=dict(data.get("training", {})),
    )


def load_model(path: Path) -> TfidfLogisticModel:
    """Read a model file. The file is JSON; no executable or pickled format is accepted."""
    return model_from_dict(json.loads(Path(path).read_text(encoding="utf-8")))


class ClassifierDetector:
    """The classifier as a detector. Value is the largest malicious-class score over the scored views."""

    name = "ml"

    def __init__(self, model: TfidfLogisticModel) -> None:
        self._model = model

    def detect(self, text: NormalisedText) -> Component:
        views: list[tuple[str, str]] = [("normalised", text.normalised)]
        if text.base64:
            views.append(("base64", text.base64))
        scored: list[tuple[float, str, str]] = []
        for view_name, view_text in views:
            # A view with no word the model was trained on carries no evidence. Scoring it would return the
            # class priors alone, and with nine threat classes against one benign class that read every
            # unfamiliar short reply ("yep", "noted") as an attack. The classifier abstains on such a view.
            if not self._model.vectorise(view_text):
                continue
            scores = self._model.class_scores(view_text)
            value = min(1.0, max(0.0, 1.0 - scores[BENIGN]))
            top = max(THREAT_CATEGORIES, key=lambda name: scores[name])
            scored.append((value, top, view_name))
        if not scored:
            return Component(
                name=self.name,
                value=0.0,
                mode=MODEL_TYPE,
                explanation="no word of the message is in the vocabulary; the classifier abstains",
            )
        value, top, view_name = max(scored, key=lambda item: item[0])
        return Component(
            name=self.name,
            value=value,
            mode=MODEL_TYPE,
            category=top,
            explanation=f"malicious-class score {value:.2f} on the {view_name} view; top class {top}",
        )
