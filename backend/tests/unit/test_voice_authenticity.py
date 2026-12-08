"""Voice authenticity building blocks: preprocessing, the detector adapter, metrics and configuration.

Signals are generated here (tone bursts standing in for speech, white noise), so the tests need no audio files
and no model. The ONNX adapter is exercised with a stand-in session, because no model ships with VoxGuard.
"""

from __future__ import annotations

import io
import wave

import numpy as np
import pytest
from pydantic import ValidationError

from app.services.voice import analyse_audio
from app.voice.detector import NO_DETECTOR, OnnxSpoofModel, detect, load_model, windows_of
from app.voice.metrics import equal_error_rate, rates_at
from app.voice.preprocess import SAMPLE_RATE, TARGET_PEAK, prepare

RNG = np.random.default_rng(20261208)


def bursts(seconds: float = 3.0, *, on: float = 0.3, off: float = 0.15, level: float = 0.3) -> np.ndarray:
    """Tone bursts over a quiet floor: speech-like on/off energy."""
    t = np.arange(int(seconds * SAMPLE_RATE)) / SAMPLE_RATE
    gate = (t % (on + off)) < on
    tone = level * np.sin(2 * np.pi * 220 * t) * (0.6 + 0.4 * np.sin(2 * np.pi * 3 * t))
    floor = RNG.normal(0, 1e-3, t.size)
    silence = np.zeros(int(0.5 * SAMPLE_RATE))
    return np.concatenate([silence, np.where(gate, tone, 0.0) + floor, silence]).astype(np.float32)


def to_wav(samples: np.ndarray) -> bytes:
    out = io.BytesIO()
    with wave.open(out, "wb") as wav:
        wav.setnchannels(1)
        wav.setsampwidth(2)
        wav.setframerate(SAMPLE_RATE)
        wav.writeframes((np.clip(samples, -1, 1) * 32767).astype(np.int16).tobytes())
    return out.getvalue()


class FakeModel:
    name = "fake.onnx#test"

    def __init__(self, score: float = 0.2, fail: bool = False) -> None:
        self.score, self.fail, self.calls = score, fail, 0

    def score_window(self, window: np.ndarray) -> float:
        self.calls += 1
        if self.fail:
            raise RuntimeError("model crashed")
        return self.score


# --- preprocessing --------------------------------------------------------------------------------------


def test_speech_like_audio_is_reliable_trimmed_and_normalised():
    prepared = prepare(bursts())
    q = prepared.quality
    assert q.reliable, q.issues
    assert 1.5 < q.speech_s < 3.2
    assert q.snr_db is not None and q.snr_db > 30
    assert prepared.samples.size < int(4.0 * SAMPLE_RATE)  # leading and trailing silence trimmed
    assert abs(float(np.max(np.abs(prepared.samples))) - TARGET_PEAK) < 1e-3


def test_silence_noise_clipping_and_short_audio_are_reported():
    assert prepare(np.zeros(SAMPLE_RATE * 2, dtype=np.float32)).quality.issues == ("SILENT",)
    noise = RNG.normal(0, 0.2, SAMPLE_RATE * 3).astype(np.float32)
    assert "NOISY" in prepare(noise).quality.issues
    buried = bursts(level=0.05) + RNG.normal(0, 0.08, bursts().size).astype(np.float32)
    assert "NOISY" in prepare(buried).quality.issues
    assert "TOO_SHORT" in prepare(bursts(seconds=0.4)).quality.issues
    assert "CLIPPED" in prepare(np.clip(bursts(level=3.0), -1, 1)).quality.issues


def test_quality_holds_numbers_only():
    values = prepare(bursts()).quality.as_dict()
    expected = {"duration_s", "speech_s", "speech_ratio", "clipped_ratio", "snr_db", "issues", "reliable"}
    assert set(values) == expected


# --- detector adapter -----------------------------------------------------------------------------------


def test_windows_cover_the_audio_and_pad_short_clips():
    window = 1000
    assert [w.size for w in windows_of(np.ones(400, dtype=np.float32), window)] == [1000]
    assert len(windows_of(np.ones(2600, dtype=np.float32), window)) == 3  # 600 left over: padded window
    assert len(windows_of(np.ones(2200, dtype=np.float32), window)) == 2  # 200 left over: dropped
    assert windows_of(np.zeros(0, dtype=np.float32), window) == []


def test_detect_averages_windows_and_never_raises():
    samples = np.ones(SAMPLE_RATE * 9, dtype=np.float32)
    result = detect(FakeModel(0.7), samples, window=SAMPLE_RATE * 4)
    assert (result.score, result.max_score, result.windows, result.error) == (0.7, 0.7, 2, False)
    failed = detect(FakeModel(fail=True), samples, window=SAMPLE_RATE * 4)
    assert failed.error and failed.score is None
    assert detect(None, samples, window=10) is NO_DETECTOR


class FakeSession:
    def __init__(self, output: list[float]) -> None:
        self.output = output

    def get_inputs(self):
        return [type("Input", (), {"name": "audio"})()]

    def run(self, _names, feeds):
        assert feeds["audio"].shape[0] == 1 and feeds["audio"].dtype == np.float32
        return [np.array([self.output], dtype=np.float32)]


def test_onnx_adapter_reads_logits_and_probabilities(tmp_path):
    path = tmp_path / "m.onnx"
    two_class = OnnxSpoofModel(path, spoof_index=1, output="logits", session=FakeSession([0.0, 2.0]))
    assert two_class.score_window(np.zeros(10, dtype=np.float32)) == pytest.approx(0.8808, abs=1e-4)
    single = OnnxSpoofModel(path, spoof_index=0, output="logits", session=FakeSession([0.0]))
    assert single.score_window(np.zeros(10, dtype=np.float32)) == pytest.approx(0.5)
    probs = OnnxSpoofModel(path, spoof_index=0, output="probabilities", session=FakeSession([0.9, 0.1]))
    assert probs.score_window(np.zeros(10, dtype=np.float32)) == pytest.approx(0.9)
    bad = OnnxSpoofModel(path, spoof_index=5, output="logits", session=FakeSession([0.0, 1.0]))
    assert detect(bad, np.ones(20, dtype=np.float32), window=10).error


def test_no_model_is_loaded_without_a_path():
    assert load_model(None, spoof_index=1, output="logits") is None


def test_analyse_audio_scores_only_reliable_audio_and_survives_bad_input():
    model = FakeModel(0.95)
    good = analyse_audio(to_wav(bursts()), model, window_seconds=4.0)
    assert good.detector.score == 0.95 and good.detector_configured
    short = analyse_audio(to_wav(bursts(seconds=0.4)), model, window_seconds=4.0)
    assert short.detector.score is None and short.detector.model == model.name
    unreadable = analyse_audio(b"not a wav", model, window_seconds=4.0)
    assert unreadable.quality.issues == ("UNREADABLE",) and unreadable.detector.score is None
    assert analyse_audio(to_wav(bursts()), None, window_seconds=4.0).detector is NO_DETECTOR


# --- metrics --------------------------------------------------------------------------------------------


def test_equal_error_rate_on_separable_and_overlapping_scores():
    assert equal_error_rate([0.1, 0.2, 0.8, 0.9], [False, False, True, True])[0] == 0.0
    eer, _ = equal_error_rate([0.1, 0.6, 0.4, 0.9], [False, False, True, True])
    assert eer == 0.5
    rates = rates_at([0.1, 0.6, 0.4, 0.9], [False, False, True, True], 0.5)
    assert (rates.real_flagged, rates.synthetic_missed) == (0.5, 0.5)
    with pytest.raises(ValueError):
        rates_at([0.1], [False], 0.5)


# --- configuration --------------------------------------------------------------------------------------


def test_detector_path_must_be_an_existing_onnx_file(settings_factory, tmp_path):
    with pytest.raises(ValidationError, match=r"must be an .onnx file"):
        settings_factory(voice_detector_path=tmp_path / "model.pth")
    with pytest.raises(ValidationError, match="existing file"):
        settings_factory(voice_detector_path=tmp_path / "missing.onnx")
    model = tmp_path / "model.onnx"
    model.write_bytes(b"x")
    assert settings_factory(voice_detector_path=model).voice_detector_path == model


def test_step_up_threshold_must_be_below_restrict(settings_factory):
    with pytest.raises(ValidationError, match="STEP_UP_SCORE"):
        settings_factory(voice_step_up_score=0.9, voice_restrict_score=0.8)
    assert settings_factory().voice_detector_path is None  # no detector by default


def test_settings_errors_name_the_problem_without_values(settings_factory, tmp_path):
    from app.core.config import describe_settings_error

    with pytest.raises(ValidationError) as exc:
        settings_factory(voice_detector_path=tmp_path / "missing.onnx")
    message = describe_settings_error(exc.value)
    assert message == "VOXGUARD_VOICE_DETECTOR_PATH does not name an existing file"
    assert str(tmp_path) not in message
