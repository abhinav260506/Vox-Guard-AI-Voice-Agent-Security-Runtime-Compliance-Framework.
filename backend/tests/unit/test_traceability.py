"""The documentation traceability checker (scripts/verify_traceability.py), run as tests.

Each test copies the real docs into a temporary folder, breaks one thing, and checks the checker
reports it. A checker that accepts everything would fail these tests.
"""

from __future__ import annotations

import importlib.util
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


def _load_checker():
    spec = importlib.util.spec_from_file_location(
        "verify_traceability", ROOT / "scripts" / "verify_traceability.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


checker = _load_checker()


def _copy_docs(tmp_path: Path) -> Path:
    shutil.copytree(ROOT / "docs", tmp_path / "docs")
    return tmp_path


def _drop_lines(path: Path, prefix: str) -> None:
    kept = [
        line
        for line in path.read_text(encoding="utf-8").splitlines(keepends=True)
        if not line.startswith(prefix)
    ]
    path.write_text("".join(kept), encoding="utf-8")


def test_repository_documentation_is_consistent() -> None:
    assert checker.run_checks(ROOT, strict=False) == []


def test_undefined_invariant_reference_is_reported(tmp_path: Path) -> None:
    root = _copy_docs(tmp_path)
    doc = root / "docs" / "threat_model.md"
    doc.write_text(doc.read_text(encoding="utf-8") + "\nSee INV-09 for details.\n", encoding="utf-8")
    problems = checker.run_checks(root, strict=False)
    assert any("INV-09" in problem for problem in problems)


def test_missing_invariant_definition_is_reported(tmp_path: Path) -> None:
    root = _copy_docs(tmp_path)
    _drop_lines(root / "docs" / "security_invariants.md", "| INV-03 |")
    problems = checker.run_checks(root, strict=False)
    assert any("INV-03 is not defined" in problem for problem in problems)


def test_missing_phase_row_is_reported(tmp_path: Path) -> None:
    root = _copy_docs(tmp_path)
    _drop_lines(root / "docs" / "implementation_plan.md", "| 7 |")
    problems = checker.run_checks(root, strict=False)
    assert any("phase(s)" in problem and "7" in problem for problem in problems)


def test_incomplete_requirement_row_is_reported(tmp_path: Path) -> None:
    root = _copy_docs(tmp_path)
    path = root / "docs" / "requirements_traceability.md"
    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    rewritten = [
        "| REQ-05 | Timestamped storage | 3, 4 |  |  |\n" if line.startswith("| REQ-05 |") else line
        for line in lines
    ]
    path.write_text("".join(rewritten), encoding="utf-8")
    problems = checker.run_checks(root, strict=False)
    assert any("REQ-05" in problem for problem in problems)


def test_strict_mode_requires_rego_and_test_coverage(tmp_path: Path) -> None:
    root = _copy_docs(tmp_path)
    problems = checker.run_checks(root, strict=True)
    assert any("does not appear in any opa-policies" in problem for problem in problems)
    assert any("does not appear in any backend/tests" in problem for problem in problems)


def test_executable_model_artefact_is_reported(tmp_path: Path) -> None:
    root = _copy_docs(tmp_path)
    (root / "models").mkdir()
    (root / "models" / "classifier.pkl").write_bytes(b"not-a-real-model")
    problems = checker.run_checks(root, strict=False)
    assert any("classifier.pkl" in problem for problem in problems)
