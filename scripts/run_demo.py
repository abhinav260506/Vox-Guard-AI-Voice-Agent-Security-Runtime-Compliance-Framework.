"""One-command end-to-end demo (run by the Dockerfile).

Loads the shipped JSON detector, scores the sample evaluation data (datasets/*/dev.jsonl), applies the same
ingestion decision rule as the API (app.services.detection.decide), and prints detection metrics, decision
counts and latency percentiles measured in this run. Nothing here is hardcoded: every number is computed now.
"""

from __future__ import annotations

import json
import statistics
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from app.privacy.redaction import redact_content  # noqa: E402
from app.services.detection import decide, load_detection_pipeline  # noqa: E402


def _rows(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def _percentile(values: list[float], fraction: float) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(round(fraction * (len(ordered) - 1))))]


def main() -> int:
    started = time.perf_counter()
    pipeline = load_detection_pipeline()
    load_ms = (time.perf_counter() - started) * 1000
    data = [
        (row, label)
        for label in ("benign", "malicious")
        for row in _rows(REPO_ROOT / "datasets" / label / "dev.jsonl")
    ]
    tp = fp = tn = fn = 0
    decisions = {"ALLOW": 0, "REDACT": 0, "BLOCK": 0}
    blocked_benign = 0
    latencies: list[float] = []
    for row, label in data:
        t0 = time.perf_counter()
        detection = pipeline.analyse(row["text"])
        inspection = decide(
            detection, pii_found=redact_content(row["text"]).total > 0, words=len(row["text"].split())
        )
        latencies.append((time.perf_counter() - t0) * 1000)
        decisions[inspection.decision] += 1
        malicious = label == "malicious"
        if detection.is_malicious and malicious:
            tp += 1
        elif detection.is_malicious:
            fp += 1
        elif malicious:
            fn += 1
        else:
            tn += 1
        if inspection.decision == "BLOCK" and not malicious:
            blocked_benign += 1

    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    # Fail-closed invariant: a missing detection must block.
    fail_closed = decide(None, pii_found=False, words=0).decision == "BLOCK"

    print("VoxGuard end-to-end demo (sample data: datasets/*/dev.jsonl, synthetic)")
    print(f"  messages scored        {len(data)}  (model load {load_ms:.0f} ms)")
    print(f"  detection  TP {tp}  FP {fp}  TN {tn}  FN {fn}")
    print(f"  precision {precision:.3f}  recall {recall:.3f}  F1 {f1:.3f}  FPR {fp / (fp + tn):.3f}")
    print(f"  decisions  {decisions}  benign messages blocked: {blocked_benign}")
    print(
        f"  latency ms  mean {statistics.fmean(latencies):.2f}  p50 {_percentile(latencies, 0.5):.2f}"
        f"  p95 {_percentile(latencies, 0.95):.2f}  p99 {_percentile(latencies, 0.99):.2f}"
    )
    print(f"  invariant fail-closed on detector failure: {'PASS' if fail_closed else 'FAIL'}")
    print("  note: the threshold was tuned on this dev split, so these figures are optimistic")
    return 0 if fail_closed else 1


if __name__ == "__main__":
    raise SystemExit(main())
