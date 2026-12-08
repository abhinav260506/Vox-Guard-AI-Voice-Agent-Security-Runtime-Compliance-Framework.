"""Audio preprocessing for authenticity checks: normalisation, speech segmentation and quality evidence.

Input is mono float32 at 16 kHz, as `app.services.speech.decode_wav` returns it. Pure functions: no I/O.

No noise reduction is applied to the audio the detector sees. Spectral denoising leaves artefacts that
synthetic-speech detectors can mistake for generated speech, and it can remove the traces they look for.
Noise is measured instead (an SNR estimate), and audio that is too noisy, too short or clipped is marked
unreliable, so the risk rules do not lean on a detector score taken from it.

Normalisation removes the DC offset and scales the peak to a fixed level. Both change loudness only, not the
spectrum. Segmentation is energy based: 25 ms frames every 10 ms, a noise floor from the quietest frames,
and speech where a frame is clearly above it.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

import numpy as np

SAMPLE_RATE: Final = 16_000
FRAME: Final = 400  # 25 ms
HOP: Final = 160  # 10 ms
TARGET_PEAK: Final = 0.9
CLIP_LEVEL: Final = 0.999
SPEECH_MARGIN_DB: Final = 10.0  # a speech frame is this far above the noise floor
SPEECH_FLOOR_DBFS: Final = -50.0  # and never quieter than this
MIN_SEGMENT_FRAMES: Final = 10  # 100 ms
MAX_GAP_FRAMES: Final = 20  # gaps under 200 ms are joined

# Below these, a detector score is not trusted. Chosen from common practice, not measured here.
MIN_SPEECH_SECONDS: Final = 1.0
MAX_CLIPPED_RATIO: Final = 0.01
MIN_SNR_DB: Final = 10.0


@dataclass(frozen=True, slots=True)
class AudioQuality:
    """Numbers about the audio, never the audio. Safe to store and to show."""

    duration_s: float
    speech_s: float
    speech_ratio: float
    clipped_ratio: float
    snr_db: float | None  # None when there is no speech or no pause to measure noise in
    issues: tuple[str, ...]  # SILENT, TOO_SHORT, CLIPPED, NOISY

    @property
    def reliable(self) -> bool:
        return not self.issues

    def as_dict(self) -> dict[str, object]:
        return {
            "duration_s": self.duration_s,
            "speech_s": self.speech_s,
            "speech_ratio": self.speech_ratio,
            "clipped_ratio": self.clipped_ratio,
            "snr_db": self.snr_db,
            "issues": list(self.issues),
            "reliable": self.reliable,
        }


@dataclass(frozen=True, slots=True)
class PreparedAudio:
    samples: np.ndarray  # normalised, from the first to the last speech frame
    segments: tuple[tuple[int, int], ...]  # speech (start, end) sample offsets in the original audio
    quality: AudioQuality


def frame_levels_db(samples: np.ndarray) -> np.ndarray:
    """RMS level of each 25 ms frame, in dBFS."""
    if samples.size < FRAME:
        samples = np.pad(samples, (0, FRAME - samples.size))
    count = 1 + (samples.size - FRAME) // HOP
    index = np.arange(FRAME)[None, :] + HOP * np.arange(count)[:, None]
    rms = np.sqrt(np.mean(np.square(samples[index], dtype=np.float64), axis=1))
    return 20.0 * np.log10(np.maximum(rms, 1e-10))


def speech_frames(levels: np.ndarray) -> tuple[np.ndarray, float]:
    """Boolean speech mask per frame, and the noise floor in dBFS."""
    floor = float(np.percentile(levels, 10))
    threshold = max(floor + SPEECH_MARGIN_DB, SPEECH_FLOOR_DBFS)
    return levels > threshold, floor


def segments_from_mask(mask: np.ndarray) -> list[tuple[int, int]]:
    """Frame runs of speech as (first frame, last frame + 1): short gaps joined, short blips dropped."""
    runs: list[list[int]] = []
    start = None
    for i, on in enumerate(mask.tolist() + [False]):
        if on and start is None:
            start = i
        elif not on and start is not None:
            if runs and start - runs[-1][1] < MAX_GAP_FRAMES:
                runs[-1][1] = i
            else:
                runs.append([start, i])
            start = None
    return [(a, b) for a, b in runs if b - a >= MIN_SEGMENT_FRAMES]


def prepare(samples: np.ndarray) -> PreparedAudio:
    """Normalise, find the speech and measure the audio. ``samples`` is mono float at 16 kHz."""
    samples = np.asarray(samples, dtype=np.float32)
    duration = samples.size / SAMPLE_RATE
    clipped = float(np.mean(np.abs(samples) >= CLIP_LEVEL)) if samples.size else 0.0
    centred = samples - (float(samples.mean()) if samples.size else 0.0)

    levels = frame_levels_db(centred)
    mask, _floor = speech_frames(levels)
    frame_runs = segments_from_mask(mask)
    segments = tuple(
        (a * HOP, min(samples.size, (b - 1) * HOP + FRAME)) for a, b in frame_runs
    )
    speech_s = sum(end - start for start, end in segments) / SAMPLE_RATE

    in_speech = np.zeros(levels.size, dtype=bool)
    for a, b in frame_runs:
        in_speech[a:b] = True
    snr = None
    if in_speech.any() and (~in_speech).any():
        snr = float(np.median(levels[in_speech]) - np.median(levels[~in_speech]))

    issues: list[str] = []
    loud = levels.size > 0 and float(np.percentile(levels, 90)) > SPEECH_FLOOR_DBFS
    if not segments:
        # Sound, but nothing stands out from it: speech buried in noise, or steady noise. Not silence.
        issues.append("NOISY" if loud else "SILENT")
    elif speech_s < MIN_SPEECH_SECONDS:
        issues.append("TOO_SHORT")
    if clipped > MAX_CLIPPED_RATIO:
        issues.append("CLIPPED")
    if snr is not None and snr < MIN_SNR_DB:
        issues.append("NOISY")

    if segments:
        voiced = centred[segments[0][0] : segments[-1][1]]
    else:
        voiced = centred
    peak = float(np.max(np.abs(voiced))) if voiced.size else 0.0
    normalised = voiced * (TARGET_PEAK / peak) if peak > 1e-4 else voiced

    quality = AudioQuality(
        duration_s=round(duration, 3),
        speech_s=round(speech_s, 3),
        speech_ratio=round(speech_s / duration, 3) if duration else 0.0,
        clipped_ratio=round(clipped, 4),
        snr_db=None if snr is None else round(snr, 1),
        issues=tuple(issues),
    )
    return PreparedAudio(samples=normalised.astype(np.float32), segments=segments, quality=quality)
