"""Evaluate a synthetic-speech detector on labelled audio and write a report.

No dataset or model ships with VoxGuard; this script measures one that you supply. Two input formats:

- `--list labels.csv`: a CSV with columns `path,label`, label `bonafide` or `spoof`, paths relative to the
  CSV file.
- `--protocol FILE --audio-dir DIR`: an ASVspoof 2019 LA protocol file (`speaker utterance - attack key`,
  key `bonafide` or `spoof`) with `DIR/<utterance>.flac`. FLAC is decoded with PyAV, which the speech extras
  install. Use this only on a dataset you trust: it is an offline tool, not a request handler.

The audio goes through the same preprocessing and window scoring as the API (app.voice). The report gives
the equal error rate on all files and on the files whose audio passed the quality checks, and the rates at
the configured step-up and restrict thresholds. A result describes that dataset only: a detector that does
well on one dataset can do badly on voices and codecs it has not seen.

    backend\\.venv\\Scripts\\python.exe scripts\\evaluate_voice.py --model model.onnx --list data\\labels.csv
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import numpy as np

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from app.services.speech import MODEL_SAMPLE_RATE, decode_wav  # noqa: E402
from app.voice.detector import OnnxSpoofModel, detect  # noqa: E402
from app.voice.metrics import equal_error_rate, rates_at  # noqa: E402
from app.voice.preprocess import SAMPLE_RATE, prepare  # noqa: E402

REPORT_DIR = REPO_ROOT / "reports" / "voice"
LABELS = {"bonafide": False, "spoof": True}


def read_list(path: Path) -> list[tuple[Path, bool]]:
    rows: list[tuple[Path, bool]] = []
    with path.open(encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            label = row["label"].strip().lower()
            if label not in LABELS:
                raise ValueError(f"unknown label {label!r}: use bonafide or spoof")
            rows.append((path.parent / row["path"].strip(), LABELS[label]))
    return rows


def read_protocol(protocol: Path, audio_dir: Path) -> list[tuple[Path, bool]]:
    rows: list[tuple[Path, bool]] = []
    for line in protocol.read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        key = parts[-1].lower()
        if key not in LABELS:
            raise ValueError(f"unknown key {key!r} in protocol")
        rows.append((audio_dir / f"{parts[1]}.flac", LABELS[key]))
    return rows


def load_audio(path: Path) -> np.ndarray:
    if path.suffix.lower() == ".wav":
        return decode_wav(path.read_bytes())
    import av  # noqa: PLC0415 - only for non-WAV datasets

    with av.open(str(path)) as container:
        resampler = av.AudioResampler(format="flt", layout="mono", rate=MODEL_SAMPLE_RATE)
        chunks = [
            frame.to_ndarray().reshape(-1)
            for packet in container.decode(audio=0)
            for frame in resampler.resample(packet)
        ]
    return np.concatenate(chunks).astype(np.float32) if chunks else np.zeros(0, dtype=np.float32)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate a synthetic-speech detector on labelled audio.")
    parser.add_argument("--model", type=Path, required=True, help="ONNX model file")
    parser.add_argument("--output", choices=("logits", "probabilities"), default="logits")
    parser.add_argument("--spoof-index", type=int, default=1)
    parser.add_argument("--window-seconds", type=float, default=4.0)
    parser.add_argument("--step-up", type=float, default=0.5)
    parser.add_argument("--restrict", type=float, default=0.9)
    parser.add_argument("--list", type=Path, help="CSV with path,label")
    parser.add_argument("--protocol", type=Path, help="ASVspoof 2019 LA protocol file")
    parser.add_argument("--audio-dir", type=Path, help="folder of <utterance>.flac for --protocol")
    parser.add_argument("--limit", type=int, default=0, help="evaluate at most this many files")
    parser.add_argument("--name", default="voice_eval", help="report name under reports/voice/")
    args = parser.parse_args(argv)

    if args.list:
        files = read_list(args.list)
        source = args.list
    elif args.protocol and args.audio_dir:
        files = read_protocol(args.protocol, args.audio_dir)
        source = args.protocol
    else:
        parser.error("give --list, or --protocol with --audio-dir")
    if args.limit:
        files = files[: args.limit]

    model = OnnxSpoofModel(args.model, spoof_index=args.spoof_index, output=args.output)
    window = round(args.window_seconds * SAMPLE_RATE)
    scores: list[float] = []
    labels: list[bool] = []
    reliable: list[bool] = []
    failed = 0
    for path, synthetic in files:
        try:
            prepared = prepare(load_audio(path))
        except (OSError, ValueError):
            failed += 1
            continue
        result = detect(model, prepared.samples, window=window)
        if result.score is None:
            failed += 1
            continue
        scores.append(result.score)
        labels.append(synthetic)
        reliable.append(prepared.quality.reliable)

    if not any(labels) or all(labels):
        print("need both bonafide and spoof files that could be scored", file=sys.stderr)
        return 2
    eer, eer_threshold = equal_error_rate(scores, labels)
    kept = [i for i, ok in enumerate(reliable) if ok]
    kept_labels = [labels[i] for i in kept]
    report: dict[str, Any] = {
        "description": (
            "Synthetic-speech detection on the listed files. Describes this dataset only; it does not show "
            "how the detector does on other voices, languages, codecs or generators."
        ),
        "measured_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "model": model.name,
        "model_sha256": hashlib.sha256(args.model.read_bytes()).hexdigest(),
        "source": {"file": source.name, "sha256": hashlib.sha256(source.read_bytes()).hexdigest()},
        "files": {"listed": len(files), "scored": len(scores), "failed": failed},
        "counts": {"bonafide": labels.count(False), "spoof": labels.count(True)},
        "eer": eer,
        "eer_threshold": eer_threshold,
        "at_step_up": asdict(rates_at(scores, labels, args.step_up)),
        "at_restrict": asdict(rates_at(scores, labels, args.restrict)),
    }
    if kept and any(kept_labels) and not all(kept_labels):
        report["reliable_audio_only"] = {
            "scored": len(kept),
            "eer": equal_error_rate([scores[i] for i in kept], kept_labels)[0],
        }
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    out = REPORT_DIR / f"{args.name}.json"
    out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"EER {eer:.4f} at threshold {eer_threshold:.4f} over {len(scores)} files; wrote {out.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
