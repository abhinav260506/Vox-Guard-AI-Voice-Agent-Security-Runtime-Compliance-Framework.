"""Optional speech adapter: availability check and transcript assembly (REQ-01).

faster-whisper is not installed in this environment. The transcription test uses a stand-in module,
so the glue code is checked and the real model is not.
"""


from __future__ import annotations

import importlib.util
import sys
import types
from types import SimpleNamespace

from app.services import speech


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
            received["audio"] = audio.read()
            received["beam"] = beam_size
            segments = [SimpleNamespace(text=" I would like "), SimpleNamespace(text="to check my balance. ")]
            return iter(segments), SimpleNamespace()

    module = types.ModuleType(speech.SPEECH_PACKAGE)
    module.WhisperModel = _StandInModel  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, speech.SPEECH_PACKAGE, module)
    monkeypatch.setattr(speech, "_model", None)

    transcript = speech.transcribe_wav(b"RIFF....WAVEfmt ")

    assert transcript == "I would like to check my balance."
    assert received["audio"] == b"RIFF....WAVEfmt "
    assert received["model"] == (speech.MODEL_NAME, "cpu", "int8")
    assert received["beam"] == 1
