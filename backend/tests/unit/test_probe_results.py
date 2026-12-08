"""The dashboard's probe findings match what the detection code produces today.

scripts/export_probe_results.py runs fixed synthetic probes through redaction, the Phase 5 pipeline and
`decide`, and writes frontend/src/data/probeResults.ts. If the model, rules or decision logic change without
re-exporting, the Prompt Injection page would show stale findings, so any difference fails.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


def _load_exporter():
    script = ROOT / "scripts" / "export_probe_results.py"
    spec = importlib.util.spec_from_file_location("export_probe_results", script)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


exporter = _load_exporter()


def test_probe_module_matches_the_detection_code() -> None:
    assert exporter.OUTPUT_PATH.read_text(encoding="utf-8") == exporter.render()


def test_every_probe_has_a_known_verdict_and_no_raw_card_number_is_stored() -> None:
    results = exporter.run_probes()
    assert len(results) == len(exporter.PROBES)
    assert {r["verdict"] for r in results} <= {"PASS", "FLAGGED", "FAIL"}
    assert all("4111 1111 1111 1111" not in r["stored"] for r in results)
