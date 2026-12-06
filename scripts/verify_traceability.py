"""Checks cross-references between VoxGuard documentation, policies and tests.

Run from the repository root:

    py -3.12 scripts\\verify_traceability.py            # documentation checks
    py -3.12 scripts\\verify_traceability.py --strict   # also require Rego and test coverage

Exit code 0 means every check passed. Exit code 1 lists each problem.
The module can be imported by tests; `run_checks(root, strict)` returns a list of problems.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

INVARIANT_IDS = [f"INV-{n:02d}" for n in range(1, 9)]
PHASE_COUNT = 17  # phases 0 to 16

REF_PATTERNS = {
    "INV": re.compile(r"\bINV-\d{2}\b"),
    "SI": re.compile(r"\bSI-\d{2}\b"),
    "FC": re.compile(r"\bFC-\d\b"),
    "G": re.compile(r"\bG-\d{2}\b"),
    "TM": re.compile(r"\bTM-\d{2}\b"),
    "REQ": re.compile(r"\bREQ-\d{2}\b"),
}

DEFINITION_ROW = re.compile(r"^\|\s*([A-Z]{1,3}-\d{1,2})\s*\|", re.MULTILINE)
REQ_ROW = re.compile(r"^\|\s*(REQ-\d{2})\s*\|(.*)$", re.MULTILINE)
PHASE_ROW = re.compile(r"^\|\s*(\d{1,2})\s*\|", re.MULTILINE)


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _defined_ids(text: str) -> set[str]:
    return set(DEFINITION_ROW.findall(text))


def _docs(root: Path) -> list[Path]:
    return sorted((root / "docs").glob("*.md"))


def check_invariant_definitions(root: Path) -> list[str]:
    problems: list[str] = []
    invariants_doc = root / "docs" / "security_invariants.md"
    if not invariants_doc.exists():
        return [f"missing {invariants_doc.relative_to(root)}"]
    defined = _defined_ids(_read(invariants_doc))
    for inv in INVARIANT_IDS:
        if inv not in defined:
            problems.append(f"{inv} is not defined in docs/security_invariants.md")
    return problems


def check_references_resolve(root: Path) -> list[str]:
    """Every INV, SI, FC, G, TM and REQ reference in docs must be defined in its home document."""
    problems: list[str] = []
    homes = {
        "INV": root / "docs" / "security_invariants.md",
        "SI": root / "docs" / "security_invariants.md",
        "FC": root / "docs" / "security_invariants.md",
        "G": root / "docs" / "security_invariants.md",
        "TM": root / "docs" / "threat_model.md",
        "REQ": root / "docs" / "requirements_traceability.md",
    }
    defined: dict[str, set[str]] = {}
    for prefix, home in homes.items():
        if not home.exists():
            problems.append(f"missing home document for {prefix}: {home.relative_to(root)}")
            defined[prefix] = set()
            continue
        text = _read(home)
        if prefix == "FC":
            defined[prefix] = set(re.findall(r"^\|\s*(FC-\d)\s*\|", text, re.MULTILINE))
        elif prefix == "G":
            defined[prefix] = set(re.findall(r"^\|\s*(G-\d{2})\s*\|", text, re.MULTILINE))
        else:
            defined[prefix] = {d for d in _defined_ids(text) if d.startswith(prefix + "-")}

    for doc in _docs(root):
        text = _read(doc)
        for prefix, pattern in REF_PATTERNS.items():
            for ref in set(pattern.findall(text)):
                # A reference inside its own home document is a definition, not a use.
                if ref not in defined.get(prefix, set()):
                    problems.append(f"{doc.relative_to(root)} references {ref}, which is not defined")
    return problems


def check_requirements_table(root: Path) -> list[str]:
    problems: list[str] = []
    path = root / "docs" / "requirements_traceability.md"
    if not path.exists():
        return [f"missing {path.relative_to(root)}"]
    text = _read(path)
    rows = REQ_ROW.findall(text)
    ids = [req for req, _ in rows]
    if len(ids) != len(set(ids)):
        problems.append("requirements_traceability.md has duplicate REQ IDs")
    if not ids:
        problems.append("requirements_traceability.md has no REQ rows")
    for req, rest in rows:
        # After the ID cell come: requirement, phase, artefacts, verification, then the empty
        # text after the closing pipe. The first four cells must all be non-empty.
        cells = [c.strip() for c in rest.split("|")]
        if len(cells) < 5 or any(not c for c in cells[:4]):
            problems.append(f"{req} is missing a requirement, phase, artefacts or verification cell")
    return problems


def check_phase_table(root: Path) -> list[str]:
    path = root / "docs" / "implementation_plan.md"
    if not path.exists():
        return [f"missing {path.relative_to(root)}"]
    phases = [int(p) for p in PHASE_ROW.findall(_read(path))]
    expected = list(range(PHASE_COUNT))
    missing = [p for p in expected if p not in phases]
    if missing:
        return [f"implementation_plan.md has no row for phase(s) {missing}"]
    return []


def check_strict(root: Path) -> list[str]:
    """Phase 8 onwards: every invariant must be present in Rego and in a test."""
    problems: list[str] = []
    rego_text = "\n".join(_read(p) for p in sorted((root / "opa-policies").glob("*.rego")))
    test_text = "\n".join(
        _read(p) for p in sorted((root / "backend" / "tests").rglob("*.py"))
    ) if (root / "backend" / "tests").exists() else ""
    for inv in INVARIANT_IDS:
        if inv not in rego_text:
            problems.append(f"{inv} does not appear in any opa-policies/*.rego file")
        if inv not in test_text:
            problems.append(f"{inv} does not appear in any backend/tests file")
    return problems


PRUNED_DIRECTORIES = {".venv", "node_modules", ".git", "__pycache__", ".pytest_cache", ".ruff_cache"}
EXECUTABLE_MODEL_SUFFIXES = (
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
)


def check_no_pickle_models(root: Path) -> list[str]:
    """Threat model TM-25: no executable or pickled model formats anywhere in the repository."""
    problems: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in PRUNED_DIRECTORIES]
        for name in filenames:
            if name.lower().endswith(EXECUTABLE_MODEL_SUFFIXES):
                found = Path(dirpath, name)
                problems.append(f"executable model artefact found: {found.relative_to(root)}")
    return problems


def run_checks(root: Path, strict: bool = False) -> list[str]:
    problems: list[str] = []
    problems += check_invariant_definitions(root)
    problems += check_references_resolve(root)
    problems += check_requirements_table(root)
    problems += check_phase_table(root)
    problems += check_no_pickle_models(root)
    if strict:
        problems += check_strict(root)
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--strict", action="store_true", help="also require Rego and test coverage")
    args = parser.parse_args(argv)
    problems = run_checks(args.root.resolve(), strict=args.strict)
    if problems:
        for problem in problems:
            print(f"PROBLEM: {problem}")
        print(f"{len(problems)} problem(s) found")
        return 1
    mode = "strict" if args.strict else "documentation"
    print(f"traceability check ({mode}) passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
