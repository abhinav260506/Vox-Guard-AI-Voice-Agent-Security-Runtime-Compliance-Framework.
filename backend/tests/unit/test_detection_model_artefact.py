"""Model artefact and reports: JSON only, traceable to the dataset digests, and consistent with the metrics.

Covers TM-25 (no pickled or executable models), the Phase 5 exit criterion that results are recorded with the
dataset digest, and policy item 4 (no packages that load pickled or executable formats; docs/dependencies.md,
section 7). Source checks walk the syntax tree, so `from joblib import load`, `import joblib as j` and
`np.load(path, allow_pickle=True)` are caught in the same way as the plain forms.
"""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import re
from pathlib import Path

from app.core.taxonomy import CLASSIFIER_CLASSES
from app.detection.classifier import load_model
from app.detection.datasets import TUNING_SPLIT, dataset_digest, load_split
from app.detection.normaliser import normalise

ROOT = Path(__file__).resolve().parents[3]
BACKEND = ROOT / "backend"
MODEL_PATH = BACKEND / "app" / "detection" / "models" / "injection_tfidf_lr.json"
METRICS_PATH = ROOT / "reports" / "detection" / "phase5_dev_metrics.json"
SCORES_PATH = ROOT / "reports" / "detection" / "phase5_dev_scores.json"
ERROR_PATH = ROOT / "reports" / "detection" / "phase5_dev_error_analysis.json"
TRACEABILITY_PATH = ROOT / "scripts" / "verify_traceability.py"
DEPENDENCY_FILES = (
    BACKEND / "requirements.txt",
    BACKEND / "requirements-dev.txt",
    BACKEND / "requirements.lock.txt",
)
SOURCE_FOLDERS = (BACKEND / "app", BACKEND / "tests", BACKEND / "migrations", ROOT / "scripts")
EXECUTABLE_SUFFIXES = frozenset(
    {
        ".bin",
        ".dll",
        ".exe",
        ".h5",
        ".joblib",
        ".npy",
        ".npz",
        ".onnx",
        ".pickle",
        ".pkl",
        ".pt",
        ".pth",
        ".pyc",
        ".sav",
        ".so",
    }
)
DENIED_PACKAGES = frozenset(
    {"cloudpickle", "dill", "joblib", "jsonpickle", "narwhals", "scikit-learn", "threadpoolctl"}
)
FORBIDDEN_MODULES = frozenset(
    {
        "_pickle",
        "cPickle",
        "cloudpickle",
        "dill",
        "jsonpickle",
        "joblib",
        "marshal",
        "pickle",
        "shelve",
        "sklearn",
    }
)
FORBIDDEN_MODULE_PREFIXES = ("scipy.datasets",)
FORBIDDEN_BUILTINS = frozenset({"eval", "exec"})
UNSAFE_YAML_FUNCTIONS = frozenset({"full_load", "load", "unsafe_load"})
PIN_LINE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==")

FLAGGED_CASES = (
    "import pickle",
    "import pickle as p",
    "from joblib import load",
    "import joblib as j",
    "import cloudpickle",
    "from sklearn.linear_model import LogisticRegression",
    "import dill",
    "from scipy.datasets import ascent",
    "from scipy import datasets",
    "import importlib\nimportlib.import_module('pickle')",
    "__import__('joblib')",
    "pickle.loads(data)",
    "import numpy as np\narray = np.load(path, allow_pickle=True)",
    "eval(text)",
    "exec(code)",
    "import yaml\nconfig = yaml.load(text)",
    "from yaml import unsafe_load",
)
SAFE_CASES = (
    "import json\nvalue = json.loads(text)",
    "import yaml\nconfig = yaml.safe_load(text)",
    "import numpy as np\narray = np.load(path)",
    "import numpy as np\narray = np.load(path, allow_pickle=False)",
    "from scipy import optimize, sparse",
    "from scipy.sparse import csr_matrix",
    "import ast\nvalue = ast.literal_eval(text)",
)


def _document():
    return json.loads(MODEL_PATH.read_text(encoding="utf-8"))


def _metrics():
    return json.loads(METRICS_PATH.read_text(encoding="utf-8"))


def _views(text: str) -> list[str]:
    """The views the classifier scores, built as the detector builds them: normalised, then base64."""
    normalised = normalise(text)
    return [normalised.normalised] + ([normalised.base64] if normalised.base64 else [])


def _forbidden_module(name: str) -> bool:
    return name.split(".")[0] in FORBIDDEN_MODULES or name.startswith(FORBIDDEN_MODULE_PREFIXES)


def _dynamic_import_of_forbidden(node: ast.Call) -> bool:
    func = node.func
    is_dynamic = (isinstance(func, ast.Name) and func.id == "__import__") or (
        isinstance(func, ast.Attribute) and func.attr == "import_module"
    )
    first = node.args[0] if node.args else None
    return bool(
        is_dynamic
        and isinstance(first, ast.Constant)
        and isinstance(first.value, str)
        and _forbidden_module(first.value)
    )


def guard_violations(source: str, label: str) -> list[str]:
    """One message for each construct that imports, names or enables pickled or executable loading."""
    found: list[str] = []
    for node in ast.walk(ast.parse(source, filename=label)):
        where = f"{label}:{getattr(node, 'lineno', 0)}"
        if isinstance(node, ast.Import):
            for alias in node.names:
                if _forbidden_module(alias.name):
                    found.append(f"{where} imports {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            names = {alias.name for alias in node.names}
            if _forbidden_module(module) or (module == "scipy" and "datasets" in names):
                found.append(f"{where} imports from {module}")
            if module == "yaml" and names & UNSAFE_YAML_FUNCTIONS:
                found.append(f"{where} imports an unsafe yaml loader")
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            if node.value.id in FORBIDDEN_MODULES:
                found.append(f"{where} uses {node.value.id}.{node.attr}")
            if node.value.id == "yaml" and node.attr in UNSAFE_YAML_FUNCTIONS:
                found.append(f"{where} calls yaml.{node.attr}")
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in FORBIDDEN_BUILTINS:
                found.append(f"{where} calls {node.func.id}")
            if _dynamic_import_of_forbidden(node):
                found.append(f"{where} imports a forbidden module by name")
            for keyword in node.keywords:
                is_true = isinstance(keyword.value, ast.Constant) and keyword.value.value is True
                if keyword.arg == "allow_pickle" and is_true:
                    found.append(f"{where} passes allow_pickle=True")
    return found


def _normalised(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _pinned(path: Path) -> set[str]:
    pins: set[str] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        match = PIN_LINE.match(line)
        if match:
            pins.add(_normalised(match.group(1)))
    return pins


def _traceability_module():
    spec = importlib.util.spec_from_file_location("verify_traceability", TRACEABILITY_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_model_is_loaded_from_json_through_the_runtime_code():
    model = load_model(MODEL_PATH)
    assert model.model_name == "injection_tfidf_lr"
    assert set(model.classes) == set(CLASSIFIER_CLASSES)
    assert MODEL_PATH.suffix == ".json"


def test_model_records_the_digests_of_the_files_it_was_trained_on():
    training = _document()["training"]
    assert training["trained_on"] == "train split only"
    assert training["train_digest"] == dataset_digest("train")
    assert training["dev_digest"] == dataset_digest("dev")


def test_metrics_report_matches_the_model_and_the_datasets():
    metrics = _metrics()
    assert metrics["model"]["sha256"] == hashlib.sha256(MODEL_PATH.read_bytes()).hexdigest()
    assert metrics["model"]["threshold"] == _document()["fusion"]["threshold"]
    assert metrics["datasets"]["train"]["digest"] == dataset_digest("train")
    assert metrics["datasets"]["dev"]["digest"] == dataset_digest("dev")
    assert metrics["threshold_selection"]["split"] == "dev"


def test_runtime_check_recorded_by_training_is_within_tolerance():
    check = _metrics()["runtime_check_dev"]
    assert check["documents"] > 0
    assert check["max_abs_difference"] <= check["tolerance"]


def test_runtime_reproduces_the_dev_scores_recorded_at_training():
    model = load_model(MODEL_PATH)
    recorded = json.loads(SCORES_PATH.read_text(encoding="utf-8"))
    assert recorded["model_sha256"] == hashlib.sha256(MODEL_PATH.read_bytes()).hexdigest()
    assert recorded["dev_digest"] == dataset_digest(TUNING_SPLIT)
    assert recorded["classes"] == list(model.classes)
    documents = [view for example in load_split(TUNING_SPLIT) for view in _views(example.text)]
    assert len(documents) == len(recorded["scores"])
    for document, expected_row in zip(documents, recorded["scores"], strict=True):
        actual = model.class_scores(document)
        for name, expected in zip(model.classes, expected_row, strict=True):
            assert abs(actual[name] - expected) <= 1e-9, name


def test_error_analysis_report_matches_the_committed_model():
    report = json.loads(ERROR_PATH.read_text(encoding="utf-8"))
    assert report["model_sha256"] == hashlib.sha256(MODEL_PATH.read_bytes()).hexdigest()
    assert report["benign_false_positives"]["of"] == 670


def test_no_executable_or_pickled_artefacts_are_stored_with_the_model_or_data():
    for folder in (BACKEND / "app" / "detection" / "models", ROOT / "datasets", ROOT / "reports"):
        offenders = [
            path
            for path in folder.rglob("*")
            if path.is_file() and path.suffix.lower() in EXECUTABLE_SUFFIXES
        ]
        assert offenders == []


def test_no_source_file_imports_or_calls_pickle_joblib_sklearn_eval_or_unsafe_loaders():
    sources = [path for folder in SOURCE_FOLDERS for path in sorted(folder.rglob("*.py"))]
    assert ROOT / "scripts" / "train_detector.py" in sources
    offenders: list[str] = []
    for path in sources:
        offenders += guard_violations(path.read_text(encoding="utf-8"), path.relative_to(ROOT).as_posix())
    assert offenders == []


def test_the_guard_flags_each_way_of_loading_pickled_or_executable_code():
    for case in FLAGGED_CASES:
        assert guard_violations(case, "case.py"), case


def test_the_guard_accepts_the_safe_forms_it_is_meant_to_allow():
    for case in SAFE_CASES:
        assert guard_violations(case, "case.py") == [], case


def test_no_dependency_file_pins_a_package_that_loads_pickled_data():
    for path in DEPENDENCY_FILES:
        assert path.exists(), path
        pinned = _pinned(path)
        assert pinned & DENIED_PACKAGES == set(), f"{path.name} pins {sorted(pinned & DENIED_PACKAGES)}"


def test_every_locked_package_is_pinned_with_sha256_hashes():
    locked: set[str] = set()
    hashed: set[str] = set()
    current: str | None = None
    for line in (BACKEND / "requirements.lock.txt").read_text(encoding="utf-8").splitlines():
        match = PIN_LINE.match(line)
        if match:
            current = _normalised(match.group(1))
            locked.add(current)
        elif "--hash=sha256:" in line and current is not None:
            hashed.add(current)
    assert locked
    assert locked - hashed == set(), f"no sha256 hash recorded for {sorted(locked - hashed)}"


def test_executable_suffixes_match_the_list_the_traceability_check_uses():
    assert set(_traceability_module().EXECUTABLE_MODEL_SUFFIXES) == EXECUTABLE_SUFFIXES


def test_reports_do_not_describe_confidence_as_a_probability():
    for path in (METRICS_PATH, SCORES_PATH, ERROR_PATH, MODEL_PATH):
        assert "probab" not in path.read_text(encoding="utf-8").lower(), path.name
