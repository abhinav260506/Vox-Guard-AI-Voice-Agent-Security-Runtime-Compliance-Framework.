"""Smoke test of the voice authenticity pipeline on real synthetic speech. Windows only; no download.

Windows' built-in text-to-speech (System.Speech) writes a few 16 kHz WAV clips into a temporary folder,
one with added noise and one too short. Each clip goes through the same analysis and risk rules as the
audio API (app.services.voice, app.voice.risk), with the text that was spoken standing in for the transcript
and the caller unverified. Nothing is stored and no network is used.

This checks the plumbing: decoding, speech segmentation, quality checks and decisions on real speech audio.
It is not a detection measurement. Every clip is synthetic, and with no detector configured the audio is
reported as not judged; pass --model to try an ONNX detector on the same clips.

    backend\\.venv\\Scripts\\python.exe scripts\\voice_smoke_test.py
"""

from __future__ import annotations

import argparse
import io
import os
import subprocess
import sys
import tempfile
import wave
from pathlib import Path

import numpy as np

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from app.services.voice import analyse_audio  # noqa: E402
from app.voice.detector import OnnxSpoofModel  # noqa: E402
from app.voice.risk import VoiceEvidence, VoiceThresholds, assess, is_sensitive_request  # noqa: E402

CLIPS = (
    ("question", "Hello, could you tell me what time the branch opens on Saturday?", None),
    ("sensitive", "Please transfer fifty thousand rupees to a new beneficiary today.", None),
    ("noisy", "Please transfer fifty thousand rupees to a new beneficiary today.", 0.8),
    ("short", "Yes.", None),
)

# Text and path reach PowerShell through environment variables, never through the command line.
SPEAK = (
    "Add-Type -AssemblyName System.Speech; "
    "$s = New-Object System.Speech.Synthesis.SpeechSynthesizer; "
    "$f = New-Object System.Speech.AudioFormat.SpeechAudioFormatInfo(16000, "
    "[System.Speech.AudioFormat.AudioBitsPerSample]::Sixteen, "
    "[System.Speech.AudioFormat.AudioChannel]::Mono); "
    "$s.SetOutputToWaveFile($env:VG_TTS_PATH, $f); $s.Speak($env:VG_TTS_TEXT); $s.Dispose()"
)


def synthesise(text: str, path: Path) -> None:
    env = {**os.environ, "VG_TTS_TEXT": text, "VG_TTS_PATH": str(path)}
    subprocess.run(  # noqa: S603 - fixed arguments, no shell
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", SPEAK],  # noqa: S607
        env=env,
        check=True,
        capture_output=True,
        timeout=60,
    )


def with_noise(audio: bytes, level: float) -> bytes:
    with wave.open(io.BytesIO(audio), "rb") as wav:
        params = wav.getparams()
        samples = np.frombuffer(wav.readframes(wav.getnframes()), dtype=np.int16).astype(np.float32)
    rng = np.random.default_rng(20261208)
    noisy = samples + rng.normal(0.0, level * 32767 * 0.1, samples.size)
    out = io.BytesIO()
    with wave.open(out, "wb") as wav:
        wav.setparams(params)
        wav.writeframes(np.clip(noisy, -32768, 32767).astype(np.int16).tobytes())
    return out.getvalue()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Voice authenticity smoke test with Windows TTS.")
    parser.add_argument("--model", type=Path, help="optional ONNX detector to try on the same clips")
    parser.add_argument("--output", choices=("logits", "probabilities"), default="logits")
    parser.add_argument("--spoof-index", type=int, default=1)
    parser.add_argument("--window-seconds", type=float, default=4.0, help="window length the model expects")
    args = parser.parse_args(argv)
    if sys.platform != "win32":
        print("this smoke test uses Windows text-to-speech", file=sys.stderr)
        return 2
    model = None
    if args.model:
        model = OnnxSpoofModel(args.model, spoof_index=args.spoof_index, output=args.output)

    print(f"{'clip':10} {'speech s':>8} {'snr dB':>7} {'issues':16} {'score':>6} {'decision':9} reasons")
    with tempfile.TemporaryDirectory() as folder:
        for name, text, noise in CLIPS:
            path = Path(folder) / f"{name}.wav"
            synthesise(text, path)
            audio = path.read_bytes()
            if noise:
                audio = with_noise(audio, noise)
            analysis = analyse_audio(audio, model, window_seconds=args.window_seconds)
            verdict = assess(
                VoiceEvidence(
                    synthetic_score=analysis.detector.score,
                    detector_configured=model is not None,
                    detector_error=analysis.detector.error,
                    audio_issues=analysis.quality.issues,
                    speaker_match=None,
                    caller_verified=False,
                    sensitive_request=is_sensitive_request(text),
                    transcript_category=None,
                ),
                VoiceThresholds(),
            )
            q = analysis.quality
            score = "-" if analysis.detector.score is None else f"{analysis.detector.score:.2f}"
            snr = "-" if q.snr_db is None else f"{q.snr_db:.0f}"
            print(
                f"{name:10} {q.speech_s:8.2f} {snr:>7} {','.join(q.issues) or '-':16} {score:>6} "
                f"{verdict.decision:9} {', '.join(verdict.reasons)}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
