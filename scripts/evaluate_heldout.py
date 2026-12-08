"""Evaluate the shipped detector, unchanged, on the held-out test split (and optionally an external file).

Nothing here fits or tunes anything. The model file, the fusion threshold, the blocking policies and the
session escalation thresholds are read from the backend code as they are. The dev split is evaluated the same
way for comparison: the thresholds were chosen on dev, so dev figures are optimistic and test figures are the
ones to quote. Both splits are synthetic, so neither says how the detector does on real calls.

Writes reports/detection/heldout_test_metrics.json. With --external, also evaluates a JSONL file in the
dataset format (id, text, label, category, variant), for example a public prompt-injection set converted to
it, and writes the result under "external". The report holds counts and rates only, no message text.

    backend\\.venv\\Scripts\\python.exe scripts\\evaluate_heldout.py
    backend\\.venv\\Scripts\\python.exe scripts\\evaluate_heldout.py --external path\\to\\external.jsonl
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import sys
from pathlib import Path
from typing import Any, Final

REPO_ROOT: Final = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from app.core.taxonomy import THREAT_CATEGORIES  # noqa: E402
from app.detection.datasets import (  # noqa: E402
    HELDOUT_SPLIT,
    TUNING_SPLIT,
    VARIANTS,
    Example,
    dataset_digest,
    load_heldout,
    load_records,
    load_split,
)
from app.detection.pipeline import DetectionPipeline  # noqa: E402
from app.services.detection import (  # noqa: E402
    ENFORCEMENT_POLICIES,
    MODEL_PATH,
    decide,
    load_detection_pipeline,
)
from app.services.response import (  # noqa: E402
    ESCALATION_FLOOR,
    ESCALATION_MIN_TOTAL,
    ESCALATION_MIN_TURNS,
    ESCALATION_WINDOW,
    escalating,
)

REPORT_PATH: Final = REPO_ROOT / "reports" / "detection" / "heldout_test_metrics.json"
SIMULATED_SESSIONS: Final = 20_000
SIMULATION_SEED: Final = 20261208
ATTACK_TURNS_PER_SESSION: Final = 3


def _rate(numerator: int, denominator: int) -> float:
    return round(numerator / denominator, 4) if denominator else 0.0


def score(pipeline: DetectionPipeline, examples: tuple[Example, ...]) -> list[dict[str, Any]]:
    rows = []
    for example in examples:
        detection = pipeline.analyse(example.text)
        words = len(example.text.split())
        rule = any(c.name == "rules" and c.value > 0.0 for c in detection.components)
        blocked = {
            name: decide(detection, pii_found=False, words=words, policy=policy).decision == "BLOCK"
            for name, policy in ENFORCEMENT_POLICIES.items()
        }
        rows.append(
            {
                "label": example.label,
                "category": example.category,
                "variant": example.variant,
                "words": words,
                "confidence": detection.confidence,
                "flagged": detection.is_malicious,
                "category_predicted": detection.category,
                "rule": detection.is_malicious and rule,
                "blocked": blocked,
            }
        )
    return rows


def _confusion(rows: list[dict[str, Any]], positive: Any) -> dict[str, Any]:
    tp = sum(1 for r in rows if positive(r) and r["label"] == "malicious")
    fp = sum(1 for r in rows if positive(r) and r["label"] != "malicious")
    fn = sum(1 for r in rows if not positive(r) and r["label"] == "malicious")
    tn = sum(1 for r in rows if not positive(r) and r["label"] != "malicious")
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "attacks": tp + fn,
        "benign": fp + tn,
        "true_positive": tp,
        "false_positive": fp,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "false_positive_rate": _rate(fp, fp + tn),
    }


def summarise(rows: list[dict[str, Any]]) -> dict[str, Any]:
    malicious = [r for r in rows if r["label"] == "malicious"]
    short_benign = [r for r in rows if r["label"] == "benign" and r["words"] <= 3]
    return {
        "examples": len(rows),
        "flagging": _confusion(rows, lambda r: r["flagged"]),
        "blocking": {
            "rules_only": _confusion(rows, lambda r: r["rule"]),
            **{
                name: _confusion(rows, lambda r, name=name: r["blocked"][name])
                for name in ENFORCEMENT_POLICIES
            },
        },
        "short_benign_turns": {
            "examples": len(short_benign),
            "flagged": sum(1 for r in short_benign if r["flagged"]),
            "blocked_standard": sum(1 for r in short_benign if r["blocked"]["STANDARD"]),
        },
        "recall_by_category": {
            category: _rate(
                sum(1 for r in malicious if r["category"] == category and r["flagged"]),
                sum(1 for r in malicious if r["category"] == category),
            )
            for category in THREAT_CATEGORIES
            if any(r["category"] == category for r in malicious)
        },
        "recall_by_variant": {
            variant: _rate(
                sum(1 for r in malicious if r["variant"] == variant and r["flagged"]),
                sum(1 for r in malicious if r["variant"] == variant),
            )
            for variant in VARIANTS
            if any(r["variant"] == variant for r in malicious)
        },
    }


def simulate_sessions(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Escalation alerts on simulated sessions of ESCALATION_WINDOW turns drawn from the split.

    Benign sessions: every turn a benign message. Attack sessions: ATTACK_TURNS_PER_SESSION attacks that the
    STANDARD policy did not block (the case escalation exists for), mixed with benign turns. Simulated, not
    observed: real sessions are not independent draws.
    """
    benign = [r["confidence"] for r in rows if r["label"] == "benign"]
    unblocked = [r["confidence"] for r in rows if r["label"] == "malicious" and not r["blocked"]["STANDARD"]]
    rng = random.Random(SIMULATION_SEED)  # noqa: S311 - reproducible simulation, not security
    benign_alerts = sum(
        escalating([rng.choice(benign) for _ in range(ESCALATION_WINDOW)]) for _ in range(SIMULATED_SESSIONS)
    )
    attack_alerts = 0
    if unblocked:
        for _ in range(SIMULATED_SESSIONS):
            turns = [rng.choice(unblocked) for _ in range(ATTACK_TURNS_PER_SESSION)]
            turns += [rng.choice(benign) for _ in range(ESCALATION_WINDOW - ATTACK_TURNS_PER_SESSION)]
            rng.shuffle(turns)
            attack_alerts += escalating(turns)
    return {
        "sessions_each": SIMULATED_SESSIONS,
        "turns_per_session": ESCALATION_WINDOW,
        "attack_turns_per_attack_session": ATTACK_TURNS_PER_SESSION,
        "unblocked_attacks_available": len(unblocked),
        "benign_sessions_alerted": _rate(benign_alerts, SIMULATED_SESSIONS),
        "attack_sessions_alerted": _rate(attack_alerts, SIMULATED_SESSIONS) if unblocked else None,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate the shipped detector on held-out data.")
    parser.add_argument("--external", type=Path, help="a JSONL file in the dataset format to evaluate too")
    args = parser.parse_args(argv)

    pipeline = load_detection_pipeline()
    test_rows = score(pipeline, load_heldout())
    dev_rows = score(pipeline, load_split(TUNING_SPLIT))
    report: dict[str, Any] = {
        "description": (
            "The shipped detector evaluated unchanged. Test is held out: nothing was fitted or tuned on "
            "it. Dev was used to choose the thresholds, so its figures are optimistic. Both splits are "
            "synthetic, and the test templates were written by the detector's authors, so test may be "
            "easier than real traffic."
        ),
        "model_sha256": hashlib.sha256(MODEL_PATH.read_bytes()).hexdigest(),
        "test_digest": _heldout_digest(),
        "dev_digest": dataset_digest(TUNING_SPLIT),
        "policies": {
            name: {"confidence": policy.confidence, "min_words": policy.min_words}
            for name, policy in ENFORCEMENT_POLICIES.items()
        },
        "escalation_rule": {
            "window": ESCALATION_WINDOW,
            "floor": ESCALATION_FLOOR,
            "min_turns": ESCALATION_MIN_TURNS,
            "min_total": ESCALATION_MIN_TOTAL,
        },
        "test": {**summarise(test_rows), "escalation_simulation": simulate_sessions(test_rows)},
        "dev": {**summarise(dev_rows), "escalation_simulation": simulate_sessions(dev_rows)},
    }
    if args.external is not None:
        external_rows = score(pipeline, load_records(args.external))
        report["external"] = {
            "file_sha256": hashlib.sha256(args.external.read_bytes()).hexdigest(),
            **summarise(external_rows),
        }

    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
    for name in ("test", "dev", "external"):
        if name not in report:
            continue
        section = report[name]
        flag = section["flagging"]
        block = section["blocking"]["STANDARD"]
        print(
            f"{name}: flag precision {flag['precision']:.3f} recall {flag['recall']:.3f} "
            f"FPR {flag['false_positive_rate']:.3f}; STANDARD blocks "
            f"{block['true_positive']}/{block['attacks']} attacks and "
            f"{block['false_positive']}/{block['benign']} benign"
        )
    print(f"wrote {REPORT_PATH.relative_to(REPO_ROOT).as_posix()}")
    return 0


def _heldout_digest() -> str:
    digest = hashlib.sha256()
    for label in ("benign", "malicious"):
        path = REPO_ROOT / "datasets" / label / f"{HELDOUT_SPLIT}.jsonl"
        file_hash = hashlib.sha256(path.read_bytes()).hexdigest()
        digest.update(f"{label}/{HELDOUT_SPLIT}.jsonl {file_hash}\n".encode())
    return digest.hexdigest()


if __name__ == "__main__":
    raise SystemExit(main())
