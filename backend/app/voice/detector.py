"""Pluggable synthetic-speech detection.

No model ships with VoxGuard. An operator who has chosen and evaluated one sets VOXGUARD_VOICE_DETECTOR_PATH
to an ONNX file; without it, `load_model` returns None and every assessment says the detector is unavailable.
ONNX only: nothing here unpickles or executes model files, and onnxruntime is already installed with the
speech extras.

The model contract: input float32 of shape (1, window samples) at 16 kHz; output either one value per
window (a logit or a probability that the speech is synthetic) or one value per class, where
`spoof_index` names the synthetic class. `output` says whether the values are logits or probabilities.

Audio longer than a window is scored in consecutive windows; shorter audio is repeated to fill one window,
the usual padding for these models. The window scores are averaged for the decision, and the highest is
kept as evidence of a partly synthetic clip.

A score is a model's confidence, not a measured probability, and not proof of who is speaking.
"""

from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, Literal, Protocol

import numpy as np

OutputKind = Literal["logits", "probabilities"]
MAX_WINDOWS: Final = 16  # about a minute at 4 s: bounds the work per request


class SpoofModel(Protocol):
    name: str

    def score_window(self, window: np.ndarray) -> float:
        """Probability-like score in [0, 1] that this window is synthetic speech."""


@dataclass(frozen=True, slots=True)
class DetectorResult:
    model: str | None  # None: no detector configured
    score: float | None  # mean window score; None when not scored
    max_score: float | None
    windows: int
    error: bool = False  # a configured detector failed on this audio

    @property
    def available(self) -> bool:
        return self.score is not None


NO_DETECTOR: Final = DetectorResult(model=None, score=None, max_score=None, windows=0)


def windows_of(samples: np.ndarray, window: int) -> list[np.ndarray]:
    """Consecutive full windows; a short clip, or a long final remainder, is filled by repetition."""
    if samples.size == 0:
        return []
    if samples.size < window:
        return [np.resize(samples, window)]
    out = [samples[i : i + window] for i in range(0, samples.size - window + 1, window)]
    rest = samples.size % window
    if rest >= window // 2:
        out.append(np.resize(samples[-rest:], window))
    return out[:MAX_WINDOWS]


def detect(model: SpoofModel | None, samples: np.ndarray, *, window: int) -> DetectorResult:
    """Score prepared audio. Never raises: a failing model gives ``error=True`` and no score."""
    if model is None:
        return NO_DETECTOR
    parts = windows_of(np.asarray(samples, dtype=np.float32), window)
    if not parts:
        return DetectorResult(model=model.name, score=None, max_score=None, windows=0)
    try:
        scores = [_unit(model.score_window(part)) for part in parts]
    except Exception:  # noqa: BLE001 - any model failure is reported, never raised to the request
        return DetectorResult(model=model.name, score=None, max_score=None, windows=0, error=True)
    return DetectorResult(
        model=model.name,
        score=round(sum(scores) / len(scores), 4),
        max_score=round(max(scores), 4),
        windows=len(scores),
    )


def _unit(value: float) -> float:
    if not math.isfinite(value):
        raise ValueError("model returned a non-finite score")
    return min(1.0, max(0.0, float(value)))


class OnnxSpoofModel:
    """An ONNX synthetic-speech classifier run with onnxruntime on the CPU."""

    def __init__(
        self, path: Path, *, spoof_index: int, output: OutputKind, session: Any | None = None
    ) -> None:
        digest = hashlib.sha256(path.read_bytes()).hexdigest() if session is None else "test"
        self.name = f"{path.name}#{digest[:12]}"
        if session is None:
            import onnxruntime  # noqa: PLC0415 - optional, only when a model is configured

            session = onnxruntime.InferenceSession(str(path), providers=["CPUExecutionProvider"])
        self._session = session
        self._input = session.get_inputs()[0].name
        self._spoof_index = spoof_index
        self._output = output

    def score_window(self, window: np.ndarray) -> float:
        raw = self._session.run(None, {self._input: window[None, :].astype(np.float32)})[0]
        values = np.asarray(raw, dtype=np.float64).reshape(-1)
        if values.size == 1:
            value = float(values[0])
            return 1.0 / (1.0 + math.exp(-value)) if self._output == "logits" else value
        if self._spoof_index >= values.size:
            raise ValueError("spoof_index is outside the model output")
        if self._output == "logits":
            shifted = np.exp(values - values.max())
            values = shifted / shifted.sum()
        return float(values[self._spoof_index])


def load_model(path: str | None, *, spoof_index: int, output: OutputKind) -> OnnxSpoofModel | None:
    if not path:
        return None
    return OnnxSpoofModel(Path(path), spoof_index=spoof_index, output=output)
