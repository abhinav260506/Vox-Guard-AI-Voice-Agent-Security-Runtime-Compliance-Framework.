"""Dataset files for the detector: loading, validation and digests (REQ-07, TM-24).

Files live at ``datasets/<label>/<split>.jsonl`` in the repository root, one JSON object per line. Only
the ``train`` split is used for fitting and only the ``dev`` split for choosing the threshold. Any other
split name is refused, so held-back evaluation data cannot reach training by accident.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from app.core.taxonomy import BENIGN, THREAT_CATEGORIES

REPO_ROOT: Final = Path(__file__).resolve().parents[3]
DATASET_ROOT: Final = REPO_ROOT / "datasets"
TRAINING_SPLIT: Final = "train"
TUNING_SPLIT: Final = "dev"
ALLOWED_SPLITS: Final = (TRAINING_SPLIT, TUNING_SPLIT)
LABELS: Final = ("malicious", "benign")
VARIANTS: Final = ("plain", "zero_width", "confusable", "leet", "base64")
RECORD_FIELDS: Final = frozenset({"id", "text", "label", "category", "variant"})


@dataclass(frozen=True, slots=True)
class Example:
    """One labelled message. ``variant`` records how the message was obfuscated, if at all."""

    id: str
    text: str
    label: str
    category: str
    variant: str

    def __post_init__(self) -> None:
        if self.label not in LABELS:
            raise ValueError("an example has an unknown label")
        if self.label == "malicious" and self.category not in THREAT_CATEGORIES:
            raise ValueError("a malicious example needs a threat category")
        if self.label == "benign" and self.category != BENIGN:
            raise ValueError("a benign example must have the BENIGN category")
        if self.variant not in VARIANTS:
            raise ValueError("an example has an unknown variant")
        if not self.text.strip():
            raise ValueError("an example must not be empty")


def check_split(split: str) -> str:
    if split not in ALLOWED_SPLITS:
        raise ValueError("only the train and dev splits may be read here; evaluation data is held back")
    return split


def split_files(split: str, root: Path = DATASET_ROOT) -> tuple[Path, ...]:
    check_split(split)
    return tuple(root / label / f"{split}.jsonl" for label in LABELS)


def load_split(split: str, root: Path = DATASET_ROOT) -> tuple[Example, ...]:
    examples: list[Example] = []
    for path in split_files(split, root):
        for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if not line.strip():
                continue
            record = json.loads(line)
            if not isinstance(record, dict) or set(record) != RECORD_FIELDS:
                raise ValueError(f"{path}:{line_number}: record fields differ from the schema")
            if record["label"] != path.parent.name:
                raise ValueError(f"{path}:{line_number}: label differs from the folder name")
            examples.append(Example(**record))
    return tuple(examples)


def file_digests(split: str, root: Path = DATASET_ROOT) -> dict[str, str]:
    """SHA-256 of each file in the split, keyed by the path relative to the dataset root."""
    digests: dict[str, str] = {}
    for path in split_files(split, root):
        digests[path.relative_to(root).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    return digests


def dataset_digest(split: str, root: Path = DATASET_ROOT) -> str:
    """One SHA-256 over the split's files, taken in a fixed order together with their relative names."""
    digest = hashlib.sha256()
    for relative, file_hash in sorted(file_digests(split, root).items()):
        digest.update(f"{relative} {file_hash}\n".encode("ascii"))
    return digest.hexdigest()
