"""Optional speech-to-text with faster-whisper (ADR-008, REQ-01).

The package is optional. Nothing here imports it when the module loads, so the backend starts without it
and without model weights. The audio route checks `speech_package_installed()` first and answers 503 when it
returns False.

The transcription path is not exercised here, because faster-whisper is not installed. The unit test uses a
stand-in module, so the glue code is checked but the real model is not.
"""


from __future__ import annotations

import importlib
import importlib.util
import io
import threading
from typing import Any, Final

SPEECH_PACKAGE: Final = "faster_whisper"
MODEL_NAME: Final = "base"

_lock = threading.Lock()
_model: Any = None


def speech_package_installed() -> bool:
    return importlib.util.find_spec(SPEECH_PACKAGE) is not None


def transcribe_wav(audio: bytes) -> str:
    """Return the transcript of WAV audio. Blocking, so the caller runs it in a worker thread."""
    global _model
    with _lock:
        if _model is None:
            module = importlib.import_module(SPEECH_PACKAGE)
            _model = module.WhisperModel(MODEL_NAME, device="cpu", compute_type="int8")
        segments, _info = _model.transcribe(io.BytesIO(audio), beam_size=1)
        return " ".join(segment.text.strip() for segment in segments).strip()
