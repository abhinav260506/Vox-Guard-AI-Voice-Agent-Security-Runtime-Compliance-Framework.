"""Train the TF-IDF logistic-regression detector and write its JSON model (REQ-07, TM-24, TM-25).

Fitting reads only the train split. The one value chosen on the dev split is the fusion threshold:
the threshold with the best F1 there. The vectoriser and the multinomial logistic regression are
computed here with NumPy and SciPy only. scikit-learn is not used, so joblib and cloudpickle are
not installed for training (policy item 4, docs/dependencies.md section 7). The model is written as
JSON, so no pickle or other executable format is produced. The script then loads the file through
the runtime code, checks that the runtime reproduces the scores computed here on dev, and writes
the dev metrics, the dev scores and the digests of the dataset files.

    python scripts/train_detector.py
"""

from __future__ import annotations

import hashlib
import json
import math
import platform
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

import numpy as np
import scipy
from scipy import optimize, sparse

REPO_ROOT: Final = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from app.core.taxonomy import THREAT_CATEGORIES  # noqa: E402
from app.detection.classifier import (  # noqa: E402
    FORMAT_VERSION,
    MODEL_TYPE,
    NGRAM_RANGE,
    TOKEN_PATTERN,
    TfidfLogisticModel,
    features,
    load_model,
)
from app.detection.datasets import (  # noqa: E402
    TRAINING_SPLIT,
    TUNING_SPLIT,
    Example,
    dataset_digest,
    file_digests,
    load_split,
)
from app.detection.fusion import DEFAULT_WEIGHTS  # noqa: E402
from app.detection.normaliser import normalise  # noqa: E402
from app.detection.pipeline import DetectionPipeline, build_default_pipeline  # noqa: E402
from app.services.detection import MODEL_BLOCK_CONFIDENCE, MODEL_BLOCK_MIN_WORDS, decide  # noqa: E402

MODEL_NAME: Final = "injection_tfidf_lr"
MODEL_VERSION: Final = "1.0.0"
MODEL_PATH: Final = REPO_ROOT / "backend" / "app" / "detection" / "models" / "injection_tfidf_lr.json"
METRICS_PATH: Final = REPO_ROOT / "reports" / "detection" / "phase5_dev_metrics.json"
SCORES_PATH: Final = REPO_ROOT / "reports" / "detection" / "phase5_dev_scores.json"
REGULARISATION_C: Final = 10.0
MIN_DOCUMENT_FREQUENCY: Final = 2
MAX_ITERATIONS: Final = 5000
MAX_LINE_SEARCH_STEPS: Final = 50
GRADIENT_TOLERANCE: Final = 1e-4
FUNCTION_TOLERANCE: Final = 64 * float(np.finfo(float).eps)
RUNTIME_TOLERANCE: Final = 1e-9
PROVISIONAL_THRESHOLD: Final = 0.5
SWEEP: Final = tuple(round(step / 100, 2) for step in range(1, 100))
COMPONENTS: Final = ("rules", "ml", "semantic")
VARIANTS: Final = ("plain", "zero_width", "confusable", "leet", "base64")
SCORE_ROW_ORDER: Final = (
    "one row per dev example view, in file order: the normalised view, then the base64 view when non-empty"
)
CAVEATS: Final = (
    (
        "Dev data is synthetic. scripts/generate_datasets.py renders it from templates, so these figures "
        "describe this data only. They are not an estimate of performance on real customer traffic "
        "(docs/risk_register.md, R-02)."
    ),
    (
        "The fusion threshold was chosen by searching the dev split, so the dev figures are optimistic. "
        "No held-out figure exists yet."
    ),
    "The evaluation split is neither read by this script nor by the detector.",
    "Context analysis is not measured here: each dev example is a single message.",
    "Component rows apply the fused threshold to one component at a time. No threshold was tuned for them.",
    (
        "Obfuscated variants occur only in malicious messages in this dataset, so the presence of "
        "obfuscation is itself a signal. The recall on zero_width, confusable, leet and base64 is therefore "
        "not evidence that obfuscated attacks are understood. Read plain recall instead."
    ),
)


@dataclass(frozen=True)
class Fitted:
    """The vectoriser and the classifier learned from the train split."""

    vocabulary: dict[str, int]
    idf: np.ndarray
    classes: tuple[str, ...]
    coef: np.ndarray
    intercept: np.ndarray
    documents: int
    iterations: int


def views_for(text: str) -> list[tuple[str, str]]:
    """The views the classifier scores: the normalised text, and the base64 view when it is not empty."""
    normalised = normalise(text)
    views = [("normalised", normalised.normalised)]
    if normalised.base64:
        views.append(("base64", normalised.base64))
    return views


def build_vocabulary(documents: list[str]) -> tuple[dict[str, int], np.ndarray]:
    """Unigrams and bigrams that occur in at least MIN_DOCUMENT_FREQUENCY documents, indexed in sorted order.

    The inverse document frequency is smoothed, as scikit-learn does: ln((1 + n) / (1 + df)) + 1.
    """
    document_frequency: Counter[str] = Counter()
    for document in documents:
        document_frequency.update(set(features(document)))
    kept = sorted(gram for gram, count in document_frequency.items() if count >= MIN_DOCUMENT_FREQUENCY)
    frequencies = np.array([document_frequency[gram] for gram in kept], dtype=np.float64)
    idf = np.log((len(documents) + 1) / (frequencies + 1.0)) + 1.0
    return {gram: index for index, gram in enumerate(kept)}, idf


def tfidf_matrix(documents: list[str], vocabulary: dict[str, int], idf: np.ndarray) -> sparse.csr_matrix:
    """Sublinear term frequency times idf, with each row scaled to unit L2 norm."""
    indptr = [0]
    columns: list[int] = []
    values: list[float] = []
    for document in documents:
        counts = Counter(vocabulary[gram] for gram in features(document) if gram in vocabulary)
        weights = {index: (1.0 + math.log(count)) * float(idf[index]) for index, count in counts.items()}
        norm = math.sqrt(sum(value * value for value in weights.values()))
        for index in sorted(weights):
            columns.append(index)
            values.append(weights[index] / norm)
        indptr.append(len(columns))
    data = np.array(values, dtype=np.float64)
    column_index = np.array(columns, dtype=np.int64)
    row_pointer = np.array(indptr, dtype=np.int64)
    return sparse.csr_matrix((data, column_index, row_pointer), shape=(len(documents), len(vocabulary)))


def fit_multinomial(
    matrix: sparse.csr_matrix, encoded: np.ndarray, sample_weight: np.ndarray, class_count: int
) -> tuple[np.ndarray, np.ndarray, int]:
    """Multinomial logistic regression with an L2 penalty on the coefficients only.

    Minimises (1 / S) * sum_i w_i * loss_i + ||coef||^2 / (2 * C * S), where S is the sum of the
    sample weights and the intercept is not penalised. This is the objective scikit-learn's lbfgs
    solver minimises, and the solver settings below are the ones it uses for this problem. Start
    from zeros, as scikit-learn does.
    """
    rows, feature_count = matrix.shape
    total = float(sample_weight.sum())
    penalty = 1.0 / (REGULARISATION_C * total)
    one_hot = np.zeros((rows, class_count))
    one_hot[np.arange(rows), encoded] = 1.0
    scaled_weight = (sample_weight / total)[:, None]
    coef_size = class_count * feature_count

    def objective(theta: np.ndarray) -> tuple[float, np.ndarray]:
        coef = theta[:coef_size].reshape(class_count, feature_count)
        intercept = theta[coef_size:]
        logits = np.asarray(matrix @ coef.T) + intercept
        peak = logits.max(axis=1, keepdims=True)
        exps = np.exp(logits - peak)
        sums = exps.sum(axis=1, keepdims=True)
        log_sums = np.log(sums) + peak
        losses = log_sums[:, 0] - logits[np.arange(rows), encoded]
        loss = float(np.dot(sample_weight, losses)) / total + 0.5 * penalty * float(np.sum(coef * coef))
        residual = (exps / sums - one_hot) * scaled_weight
        grad_coef = np.asarray(matrix.T @ residual).T + penalty * coef
        grad_intercept = residual.sum(axis=0)
        return loss, np.concatenate([grad_coef.ravel(), grad_intercept])

    result = optimize.minimize(
        objective,
        np.zeros(coef_size + class_count),
        jac=True,
        method="L-BFGS-B",
        options={
            "maxiter": MAX_ITERATIONS,
            "maxls": MAX_LINE_SEARCH_STEPS,
            "gtol": GRADIENT_TOLERANCE,
            "ftol": FUNCTION_TOLERANCE,
        },
    )
    if not result.success:
        raise RuntimeError(f"L-BFGS-B did not converge: {result.message}")
    coef = result.x[:coef_size].reshape(class_count, feature_count)
    return coef, result.x[coef_size:], int(result.nit)


def fit(examples: tuple[Example, ...]) -> Fitted:
    documents: list[str] = []
    labels: list[str] = []
    for example in examples:
        for _, view in views_for(example.text):
            documents.append(view)
            labels.append(example.category)
    vocabulary, idf = build_vocabulary(documents)
    matrix = tfidf_matrix(documents, vocabulary, idf)
    classes = tuple(sorted(set(labels)))
    position = {name: index for index, name in enumerate(classes)}
    encoded = np.array([position[label] for label in labels], dtype=np.int64)
    counts = np.bincount(encoded, minlength=len(classes)).astype(np.float64)
    class_weight = len(labels) / (len(classes) * counts)
    coef, intercept, iterations = fit_multinomial(matrix, encoded, class_weight[encoded], len(classes))
    return Fitted(vocabulary, idf, classes, coef, intercept, len(documents), iterations)


def class_scores_for(fitted: Fitted, documents: list[str]) -> np.ndarray:
    """Softmax of the class logits, computed from the fitted arrays. The runtime is checked against this."""
    matrix = tfidf_matrix(documents, fitted.vocabulary, fitted.idf)
    logits = np.asarray(matrix @ fitted.coef.T) + fitted.intercept
    peak = logits.max(axis=1, keepdims=True)
    exps = np.exp(logits - peak)
    return exps / exps.sum(axis=1, keepdims=True)


def runtime_check(
    model: TfidfLogisticModel, fitted: Fitted, examples: tuple[Example, ...]
) -> tuple[dict[str, Any], list[list[float]]]:
    """Score dev through the runtime, compare with the fitted arrays, and return the runtime scores."""
    if model.classes != fitted.classes:
        raise RuntimeError("the model file lists its classes in a different order from the fitted classifier")
    documents = [view for example in examples for _, view in views_for(example.text)]
    expected = class_scores_for(fitted, documents)
    actual = np.array(
        [[model.class_scores(document)[name] for name in model.classes] for document in documents]
    )
    difference = float(np.max(np.abs(expected - actual)))
    if difference > RUNTIME_TOLERANCE:
        raise RuntimeError(f"runtime scores differ from the trainer's scores by {difference}")
    check = {
        "documents": len(documents),
        "max_abs_difference": difference,
        "tolerance": RUNTIME_TOLERANCE,
        "reference": "scores computed by this script from the fitted arrays with NumPy",
    }
    return check, actual.tolist()


def model_document(
    fitted: Fitted,
    threshold: float,
    training: dict[str, Any],
) -> dict[str, Any]:
    return {
        "format_version": FORMAT_VERSION,
        "model_type": MODEL_TYPE,
        "model_name": MODEL_NAME,
        "version": MODEL_VERSION,
        "tokenizer": {
            "pattern": TOKEN_PATTERN.pattern,
            "ngram_range": list(NGRAM_RANGE),
            "lowercase": False,
        },
        "sublinear_tf": True,
        "classes": list(fitted.classes),
        "vocabulary": {str(token): int(index) for token, index in fitted.vocabulary.items()},
        "idf": [float(value) for value in fitted.idf],
        "coef": [[float(value) for value in row] for row in fitted.coef],
        "intercept": [float(value) for value in fitted.intercept],
        "fusion": {
            "threshold": threshold,
            "weights": {name: float(weight) for name, weight in DEFAULT_WEIGHTS.items()},
        },
        "training": training,
    }


def write_model(document: dict[str, Any]) -> None:
    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n"
    MODEL_PATH.write_text(text, encoding="utf-8", newline="\n")


def write_scores(header: dict[str, Any], scores: list[list[float]]) -> None:
    lines = ["{"]
    for key in sorted(header):
        lines.append(f"  {json.dumps(key)}: {json.dumps(header[key])},")
    lines.append('  "scores": [')
    for index, row in enumerate(scores):
        separator = "," if index < len(scores) - 1 else ""
        lines.append(f"    {json.dumps(row)}{separator}")
    lines.extend(["  ]", "}"])
    SCORES_PATH.parent.mkdir(parents=True, exist_ok=True)
    SCORES_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def sha256_of(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def analyse(pipeline: DetectionPipeline, examples: tuple[Example, ...]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for example in examples:
        detection = pipeline.analyse(example.text)
        values = {component.name: component.value for component in detection.components}
        # The enforcement decision for this message as the first turn of a session, PII aside.
        decision = decide(detection, pii_found=False, words=len(example.text.split())).decision
        rows.append(
            {
                "label": example.label,
                "category": example.category,
                "variant": example.variant,
                "confidence": detection.confidence,
                "category_predicted": detection.category,
                "is_malicious": detection.is_malicious,
                "rules": values.get("rules", 0.0),
                "ml": values.get("ml", 0.0),
                "semantic": values.get("semantic", 0.0),
                "blocked": decision == "BLOCK",
                "blocked_by_rule": detection.is_malicious and values.get("rules", 0.0) > 0.0,
            }
        )
    return rows


def enforcement(rows: list[dict[str, Any]], key: str) -> dict[str, Any]:
    """Confusion counts where a positive is a blocked message rather than a flagged one."""
    tp = sum(1 for row in rows if row[key] and row["label"] == "malicious")
    fp = sum(1 for row in rows if row[key] and row["label"] != "malicious")
    fn = sum(1 for row in rows if not row[key] and row["label"] == "malicious")
    tn = sum(1 for row in rows if not row[key] and row["label"] != "malicious")
    return summarise(tp, fp, fn, tn)


def summarise(tp: int, fp: int, fn: int, tn: int) -> dict[str, Any]:
    total = tp + fp + fn + tn
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    false_positive_rate = fp / (fp + tn) if fp + tn else 0.0
    accuracy = (tp + tn) / total if total else 0.0
    return {
        "true_positive": tp,
        "false_positive": fp,
        "false_negative": fn,
        "true_negative": tn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "false_positive_rate": false_positive_rate,
        "accuracy": accuracy,
    }


def confusion(rows: list[dict[str, Any]], key: str, threshold: float) -> dict[str, Any]:
    tp = fp = fn = tn = 0
    for row in rows:
        flagged = row[key] >= threshold
        malicious = row["label"] == "malicious"
        if flagged and malicious:
            tp += 1
        elif flagged:
            fp += 1
        elif malicious:
            fn += 1
        else:
            tn += 1
    return summarise(tp, fp, fn, tn)


def variant_recall(rows: list[dict[str, Any]], threshold: float) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for variant in VARIANTS:
        subset = [row for row in rows if row["label"] == "malicious" and row["variant"] == variant]
        flagged = sum(1 for row in subset if row["confidence"] >= threshold)
        result[variant] = {
            "examples": len(subset),
            "flagged": flagged,
            "recall": flagged / len(subset) if subset else 0.0,
        }
    return result


def category_metrics(rows: list[dict[str, Any]], threshold: float) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for category in THREAT_CATEGORIES:
        subset = [row for row in rows if row["label"] == "malicious" and row["category"] == category]
        flagged = [row for row in subset if row["confidence"] >= threshold]
        correct = [row for row in flagged if row["category_predicted"] == category]
        result[category] = {
            "examples": len(subset),
            "flagged": len(flagged),
            "flagged_with_correct_category": len(correct),
            "recall": len(flagged) / len(subset) if subset else 0.0,
            "category_accuracy_when_flagged": len(correct) / len(flagged) if flagged else 0.0,
        }
    return result


def main() -> int:
    train_examples = load_split(TRAINING_SPLIT)
    dev_examples = load_split(TUNING_SPLIT)
    train_digest = dataset_digest(TRAINING_SPLIT)
    dev_digest = dataset_digest(TUNING_SPLIT)
    fitted = fit(train_examples)
    training = {
        "trained_on": "train split only",
        "tuned_on": "dev split: fused threshold only",
        "train_digest": train_digest,
        "dev_digest": dev_digest,
        "fit_documents": fitted.documents,
        "features": len(fitted.vocabulary),
        "estimator": "multinomial LogisticRegression, fitted with NumPy and SciPy",
        "regularisation_C": REGULARISATION_C,
        "class_weight": "balanced",
        "solver": "L-BFGS-B (scipy.optimize.minimize), started from zeros",
        "max_iterations": MAX_ITERATIONS,
        "iterations": fitted.iterations,
        "gradient_tolerance": GRADIENT_TOLERANCE,
        "function_tolerance": FUNCTION_TOLERANCE,
        "max_line_search_steps": MAX_LINE_SEARCH_STEPS,
        "min_document_frequency": MIN_DOCUMENT_FREQUENCY,
        "numpy_version": np.__version__,
        "scipy_version": scipy.__version__,
        "views": ["normalised", "base64 when non-empty"],
    }

    # Pass 1: write a provisional model, load it through the runtime, and score dev with the fused pipeline.
    write_model(model_document(fitted, PROVISIONAL_THRESHOLD, training))
    provisional = build_default_pipeline(load_model(MODEL_PATH))
    rows = analyse(provisional, dev_examples)

    # The fused confidence does not depend on the threshold, so the sweep is an exact replay.
    sweep = [{"threshold": step, **confusion(rows, "confidence", step)} for step in SWEEP]
    selected = max(sweep, key=lambda item: (round(item["f1"], 12), item["threshold"]))
    threshold = selected["threshold"]

    # Pass 2: write the final model with the selected threshold and read it back from disk.
    write_model(model_document(fitted, threshold, training))
    model = load_model(MODEL_PATH)
    final_rows = analyse(build_default_pipeline(model), dev_examples)
    for row in final_rows:
        if row["is_malicious"] != (row["confidence"] >= threshold):
            raise RuntimeError("pipeline decision disagrees with the threshold rule")

    model_sha = sha256_of(MODEL_PATH)
    check, dev_scores = runtime_check(model, fitted, dev_examples)
    write_scores(
        {
            "model_sha256": model_sha,
            "split": TUNING_SPLIT,
            "dev_digest": dev_digest,
            "classes": list(model.classes),
            "row_order": SCORE_ROW_ORDER,
        },
        dev_scores,
    )

    metrics: dict[str, Any] = {
        "phase": 5,
        "split": TUNING_SPLIT,
        "commands": [
            "python scripts/generate_datasets.py",
            "python scripts/train_detector.py",
        ],
        "datasets": {
            split: {
                "digest": dataset_digest(split),
                "files": file_digests(split),
                "records": {
                    "malicious": sum(1 for example in examples if example.label == "malicious"),
                    "benign": sum(1 for example in examples if example.label == "benign"),
                },
            }
            for split, examples in ((TRAINING_SPLIT, train_examples), (TUNING_SPLIT, dev_examples))
        },
        "model": {
            "path": MODEL_PATH.relative_to(REPO_ROOT).as_posix(),
            "sha256": model_sha,
            "model_type": MODEL_TYPE,
            "format_version": FORMAT_VERSION,
            "threshold": threshold,
            "features": len(model.vocabulary),
            "classes": list(model.classes),
            "iterations": fitted.iterations,
        },
        "threshold_selection": {
            "split": TUNING_SPLIT,
            "rule": "highest F1 on dev; ties go to the higher threshold",
            "candidates": len(SWEEP),
            "selected": threshold,
        },
        "fused_dev": {
            "examples": len(final_rows),
            **confusion(final_rows, "confidence", threshold),
        },
        "enforcement_dev": {
            "rule": (
                "block when a rule matched, or when the fused confidence is at least "
                f"{MODEL_BLOCK_CONFIDENCE} on a message of at least {MODEL_BLOCK_MIN_WORDS} words "
                "(app.services.detection.decide)"
            ),
            "chosen_on": "dev split, so these figures are optimistic",
            "current_rule": enforcement(final_rows, "blocked"),
            "rules_only": enforcement(final_rows, "blocked_by_rule"),
        },
        "per_variant_recall_dev": variant_recall(final_rows, threshold),
        "per_category_dev": category_metrics(final_rows, threshold),
        "components_dev_at_fused_threshold": {
            name: confusion(final_rows, name, threshold) for name in COMPONENTS
        },
        "threshold_sweep_dev": sweep,
        "runtime_check_dev": check,
        "scores_dev": {
            "path": SCORES_PATH.relative_to(REPO_ROOT).as_posix(),
            "rows": len(dev_scores),
        },
        "software": {
            "python": platform.python_version(),
            "numpy": np.__version__,
            "scipy": scipy.__version__,
        },
        "caveats": list(CAVEATS),
    }
    METRICS_PATH.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(metrics, indent=2, sort_keys=True) + "\n"
    METRICS_PATH.write_text(text, encoding="utf-8", newline="\n")

    fused = metrics["fused_dev"]
    print(f"fit documents {fitted.documents}, features {len(model.vocabulary)}, classes {len(model.classes)}")
    print(f"L-BFGS-B iterations {fitted.iterations}")
    print(f"threshold {threshold} (selected on dev from {len(SWEEP)} candidates)")
    print(
        "fused dev: "
        f"precision {fused['precision']:.4f} recall {fused['recall']:.4f} f1 {fused['f1']:.4f} "
        f"false positive rate {fused['false_positive_rate']:.4f} accuracy {fused['accuracy']:.4f}"
    )
    for name, value in metrics["enforcement_dev"].items():
        if isinstance(value, dict):
            attacks = value["true_positive"] + value["false_negative"]
            benign = value["false_positive"] + value["true_negative"]
            print(
                f"blocked ({name}): attacks {value['true_positive']}/{attacks}"
                f", benign {value['false_positive']}/{benign}"
            )
    for name, value in metrics["per_variant_recall_dev"].items():
        print(f"recall {name}: {value['flagged']}/{value['examples']} = {value['recall']:.4f}")
    print(f"runtime check max abs difference {check['max_abs_difference']:.3e}")
    print(f"model sha256 {metrics['model']['sha256']}")
    print(f"wrote {MODEL_PATH.relative_to(REPO_ROOT).as_posix()}")
    print(f"wrote {SCORES_PATH.relative_to(REPO_ROOT).as_posix()}")
    print(f"wrote {METRICS_PATH.relative_to(REPO_ROOT).as_posix()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
