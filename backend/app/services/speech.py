"""Optional speech-to-text with faster-whisper (ADR-008, REQ-01).

The package is optional. Nothing here imports it when the module loads, so the backend starts without it
and without model weights. The audio route checks `speech_package_installed()` first and answers 503 when it
returns False.

The WAV is decoded here with the standard-library `wave` module and handed to the model as 16 kHz float
samples. faster-whisper's own decoder (PyAV/FFmpeg) is not used: it is a large parser to expose to untrusted
uploads, and faster-whisper 1.2.1 is incompatible with PyAV 19 (`av.open` lost `metadata_errors`).
Verified end to end on 2026-12-06 with faster-whisper 1.2.1 and the `base` model; unit tests use a stand-in.
"""


from __future__ import annotations

import importlib
import importlib.util
import io
import threading
import wave
from typing import Any, Final

import numpy as np

SPEECH_PACKAGE: Final = "faster_whisper"
MODEL_NAME: Final = "base"
MODEL_SAMPLE_RATE: Final = 16_000
_SAMPLE_DTYPES: Final = {1: np.uint8, 2: np.int16, 4: np.int32}

_lock = threading.Lock()
_model: Any = None


def speech_package_installed() -> bool:
    return importlib.util.find_spec(SPEECH_PACKAGE) is not None


def decode_wav(audio: bytes) -> np.ndarray:
    """Decode PCM WAV into mono float32 samples in [-1, 1] at 16 kHz. Raises ValueError if unsupported."""
    try:
        with wave.open(io.BytesIO(audio), "rb") as wav:
            channels, width, rate = wav.getnchannels(), wav.getsampwidth(), wav.getframerate()
            frames = wav.readframes(wav.getnframes())
    except (wave.Error, EOFError) as exc:
        raise ValueError("not a PCM WAV file") from exc
    if width not in _SAMPLE_DTYPES or channels < 1 or rate < 1:
        raise ValueError("unsupported WAV sample format")
    samples = np.frombuffer(frames, dtype=_SAMPLE_DTYPES[width]).astype(np.float32)
    if width == 1:
        samples = (samples - 128.0) / 128.0  # 8-bit WAV is unsigned
    else:
        samples /= float(2 ** (8 * width - 1))
    usable = samples.size - samples.size % channels
    samples = samples[:usable].reshape(-1, channels).mean(axis=1)
    if rate != MODEL_SAMPLE_RATE and samples.size:
        target = max(1, round(samples.size * MODEL_SAMPLE_RATE / rate))
        positions = np.linspace(0, samples.size - 1, target)
        samples = np.interp(positions, np.arange(samples.size), samples).astype(np.float32)
    return samples


def transcribe_wav(audio: bytes) -> str:
    """Return the transcript of WAV audio. Blocking, so the caller runs it in a worker thread."""
    global _model
    samples = decode_wav(audio)
    with _lock:
        if _model is None:
            module = importlib.import_module(SPEECH_PACKAGE)
            _model = module.WhisperModel(MODEL_NAME, device="cpu", compute_type="int8")
        segments, _info = _model.transcribe(samples, beam_size=1)
        return " ".join(segment.text.strip() for segment in segments).strip()
