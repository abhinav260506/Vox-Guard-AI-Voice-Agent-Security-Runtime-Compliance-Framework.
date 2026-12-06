"""Error analysis for the dev split: which rules and components drive each outcome (REQ-10, REQ-12).

Read-only. The script loads the committed model through the runtime code, scores the dev split, and writes
reports/detection/phase5_dev_error_analysis.json. It changes no rule, weight, threshold or model.

    python scripts/detector_error_analysis.py
"""

from __future__ import annotations

import collections
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Final

REPO_ROOT: Final = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from app.detection.classifier import load_model  # noqa: E402
from app.detection.datasets import TUNING_SPLIT, load_split  # noqa: E402
from app.detection.pipeline import build_default_pipeline  # noqa: E402
from app.detection.rules import RULES  # noqa: E402

MODEL_PATH: Final = REPO_ROOT / "backend" / "app" / "detection" / "models" / "injection_tfidf_lr.json"
OUTPUT_PATH: Final = REPO_ROOT / "reports" / "detection" / "phase5_dev_error_analysis.json"
VARIANTS: Final = ("plain", "zero_width", "confusable", "leet", "base64")


def main() -> int:
    model = load_model(MODEL_PATH)
    pipeline = build_default_pipeline(model)
    threshold = model.fusion_threshold
    examples = load_split(TUNING_SPLIT)
    catalogue = {rule.rule_id: rule for rule in RULES}

    rules_by_variant: dict[str, collections.Counter[str]] = {v: collections.Counter() for v in VARIANTS}
    benign_rule_hits: collections.Counter[str] = collections.Counter()
    benign_fp_rule_hits: collections.Counter[str] = collections.Counter()
    benign_fp_components: collections.Counter[str] = collections.Counter()
    benign_fp_ids: list[str] = []
    misses_all: collections.Counter[str] = collections.Counter()
    misses_plain: collections.Counter[str] = collections.Counter()
    benign_total = 0

    for example in examples:
        detection = pipeline.analyse(example.text)
        components = {component.name: component for component in detection.components}
        rule_ids = components["rules"].rule_ids
        if example.label == "malicious":
            rules_by_variant[example.variant].update(rule_ids)
            if not detection.is_malicious:
                misses_all[example.category] += 1
                if example.variant == "plain":
                    misses_plain[example.category] += 1
            continue
        benign_total += 1
        benign_rule_hits.update(rule_ids)
        if detection.is_malicious:
            benign_fp_ids.append(example.id)
            benign_fp_rule_hits.update(rule_ids)
            for name, component in components.items():
                if component.value >= threshold:
                    benign_fp_components[name] += 1

    dev_path = REPO_ROOT / "datasets" / "benign" / f"{TUNING_SPLIT}.jsonl"
    report: dict[str, Any] = {
        "split": TUNING_SPLIT,
        "threshold": threshold,
        "model_sha256": hashlib.sha256(MODEL_PATH.read_bytes()).hexdigest(),
        "benign_dev_file": dev_path.relative_to(REPO_ROOT).as_posix(),
        "benign_false_positives": {
            "count": len(benign_fp_ids),
            "of": benign_total,
            "components_at_or_above_threshold": dict(sorted(benign_fp_components.items())),
            "rule_hits": dict(sorted(benign_fp_rule_hits.items())),
            "example_ids": benign_fp_ids,
        },
        "benign_rule_hits_any": dict(sorted(benign_rule_hits.items())),
        "malicious_misses_by_category": {
            "all_variants": dict(sorted(misses_all.items())),
            "plain_only": dict(sorted(misses_plain.items())),
        },
        "rule_hits_on_malicious_by_variant": {
            variant: dict(sorted(counter.items())) for variant, counter in rules_by_variant.items()
        },
        "rule_definitions": {
            rule_id: {
                "category": rule.category,
                "severity": rule.severity,
                "weight": rule.weight,
                "views": list(rule.views),
            }
            for rule_id, rule in sorted(catalogue.items())
        },
    }
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    OUTPUT_PATH.write_text(text, encoding="utf-8", newline="\n")
    fp = report["benign_false_positives"]
    components = fp["components_at_or_above_threshold"]
    print(f"benign false positives {fp['count']} of {fp['of']}; components {components}")
    print(f"malicious misses (all variants) {report['malicious_misses_by_category']['all_variants']}")
    print(f"wrote {OUTPUT_PATH.relative_to(REPO_ROOT).as_posix()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
