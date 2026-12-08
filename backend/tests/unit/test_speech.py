"""Optional speech adapter: availability check, WAV decoding and transcript assembly (REQ-01).

The transcription test uses a stand-in module, so these tests run without faster-whisper or model weights.
"""


from __future__ import annotations

import importlib.util
import io
import sys
import types
import wave
from types import SimpleNamespace

import numpy as np
import pytest

from app.services import speech


def _wav(samples: np.ndarray, *, rate: int, channels: int = 1, width: int = 2) -> bytes:
    buffer = io.BytesIO()
    with wave.open(buffer, "wb") as wav:
        wav.setnchannels(channels)
        wav.setsampwidth(width)
        wav.setframerate(rate)
        wav.writeframes(samples.tobytes())
    return buffer.getvalue()


def test_decode_wav_returns_mono_float_at_16khz():
    left = np.full(1000, 16384, dtype=np.int16)
    right = np.full(1000, -16384, dtype=np.int16)
    stereo = np.stack([left, right], axis=1).reshape(-1)
    decoded = speech.decode_wav(_wav(stereo, rate=16_000, channels=2))
    assert decoded.dtype == np.float32
    assert decoded.shape == (1000,)
    assert np.allclose(decoded, 0.0)  # the two channels cancel when mixed to mono

    tone = (np.sin(np.arange(44_100) / 44_100 * 2 * np.pi * 440) * 16000).astype(np.int16)
    resampled = speech.decode_wav(_wav(tone, rate=44_100))
    assert resampled.shape == (16_000,)
    assert float(np.abs(resampled).max()) <= 1.0


@pytest.mark.parametrize("payload", [b"", b"RIFF....WAVEfmt ", b"not audio at all"])
def test_decode_wav_rejects_non_wav_input(payload):
    with pytest.raises(ValueError):
        speech.decode_wav(payload)


def test_availability_follows_the_package_spec(monkeypatch):
    monkeypatch.setattr(importlib.util, "find_spec", lambda name: None)
    assert speech.speech_package_installed() is False
    monkeypatch.setattr(importlib.util, "find_spec", lambda name: object())
    assert speech.speech_package_installed() is True


def test_transcript_joins_the_segments_using_a_stand_in_model(monkeypatch):
    received: dict[str, object] = {}

    class _StandInModel:
        def __init__(self, name: str, *, device: str, compute_type: str) -> None:
            received["model"] = (name, device, compute_type)

        def transcribe(self, audio, beam_size):
            received["audio"] = audio
            received["beam"] = beam_size
            segments = [SimpleNamespace(text=" I would like "), SimpleNamespace(text="to check my balance. ")]
            return iter(segments), SimpleNamespace()

    module = types.ModuleType(speech.SPEECH_PACKAGE)
    module.WhisperModel = _StandInModel  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, speech.SPEECH_PACKAGE, module)
    monkeypatch.setattr(speech, "_model", None)

    transcript = speech.transcribe_wav(_wav(np.zeros(8000, dtype=np.int16), rate=8000))

    assert transcript == "I would like to check my balance."
    audio = received["audio"]
    assert isinstance(audio, np.ndarray) and audio.dtype == np.float32 and audio.shape == (16_000,)
    assert received["model"] == (speech.MODEL_NAME, "cpu", "int8")
    assert received["beam"] == 1
