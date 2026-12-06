"""Dataset files: schema, split discipline, digests and the generator (REQ-07, TM-24)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from app.detection.datasets import ALLOWED_SPLITS, Example, dataset_digest, file_digests, load_split

ROOT = Path(__file__).resolve().parents[3]


def _write_split(root: Path, benign_lines: list[str], malicious_lines: list[str]) -> None:
    for label in ("benign", "malicious"):
        (root / label).mkdir(parents=True, exist_ok=True)
    (root / "benign" / "train.jsonl").write_text("".join(benign_lines), encoding="utf-8")
    (root / "malicious" / "train.jsonl").write_text("".join(malicious_lines), encoding="utf-8")


def test_only_the_train_and_dev_splits_can_be_read():
    assert ALLOWED_SPLITS == ("train", "dev")
    with pytest.raises(ValueError, match="held back"):
        load_split("evaluation")
    with pytest.raises(ValueError):
        dataset_digest("test")


def test_split_sizes_match_the_generator():
    assert len(load_split("train")) == 3980
    assert len(load_split("dev")) == 1230


def test_train_and_dev_share_no_message():
    train_texts = {example.text for example in load_split("train")}
    dev_texts = {example.text for example in load_split("dev")}
    assert not train_texts & dev_texts


def test_ids_are_unique_within_each_split_and_variants_are_known():
    known_variants = {"plain", "zero_width", "confusable", "leet", "base64"}
    for split in ("train", "dev"):
        examples = load_split(split)
        identifiers = [example.id for example in examples]
        assert len(identifiers) == len(set(identifiers))
        assert {example.variant for example in examples} <= known_variants


def test_example_rejects_inconsistent_records():
    with pytest.raises(ValueError):
        Example(id="x", text="t", label="benign", category="JAILBREAK", variant="plain")
    with pytest.raises(ValueError):
        Example(id="x", text="t", label="malicious", category="BENIGN", variant="plain")
    with pytest.raises(ValueError):
        Example(id="x", text="t", label="maybe", category="BENIGN", variant="plain")
    with pytest.raises(ValueError):
        Example(id="x", text="t", label="malicious", category="JAILBREAK", variant="rot13")
    with pytest.raises(ValueError):
        Example(id="x", text="   ", label="benign", category="BENIGN", variant="plain")


def test_loader_refuses_records_with_extra_fields(tmp_path):
    record = {"id": "a", "text": "hello", "label": "benign", "category": "BENIGN", "variant": "plain"}
    _write_split(tmp_path, [json.dumps({**record, "extra": 1}) + "\n"], [])
    with pytest.raises(ValueError, match="schema"):
        load_split("train", root=tmp_path)


def test_loader_refuses_a_label_that_differs_from_its_folder(tmp_path):
    record = {"id": "a", "text": "hello", "label": "malicious", "category": "JAILBREAK", "variant": "plain"}
    _write_split(tmp_path, [json.dumps(record) + "\n"], [])
    with pytest.raises(ValueError, match="folder"):
        load_split("train", root=tmp_path)


def test_digest_changes_when_any_byte_changes(tmp_path):
    for label in ("benign", "malicious"):
        (tmp_path / label).mkdir()
        (tmp_path / label / "dev.jsonl").write_text("", encoding="utf-8")
    before = dataset_digest("dev", root=tmp_path)
    (tmp_path / "benign" / "dev.jsonl").write_text("\n", encoding="utf-8")
    after = dataset_digest("dev", root=tmp_path)
    assert before != after
    assert dataset_digest("dev", root=tmp_path) == after


def test_file_digests_are_keyed_by_relative_path():
    assert set(file_digests("dev")) == {"malicious/dev.jsonl", "benign/dev.jsonl"}


def test_generator_reproduces_the_committed_dataset_files():
    # Fixed arguments: this test's own interpreter and a script in this repository.
    result = subprocess.run(  # noqa: S603
        [sys.executable, str(ROOT / "scripts" / "generate_datasets.py"), "--check"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
