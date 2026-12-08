# VoxGuard: project guide for Claude Code

VoxGuard is a defensive security platform that monitors autonomous AI voice agents. It detects prompt injection, jailbreaks, PII exposure and unauthorised tool use, decides whether sensitive actions may proceed, records tamper-evident evidence, raises incidents and exports SIEM events.

Read before changing behaviour: `docs/architecture.md`, `docs/security_invariants.md`, `docs/implementation_plan.md`.

## Ground rules

- Work in phases in order. Phase status lives in `docs/implementation_plan.md`. A phase is done only after its verification has run, and the real output is recorded.
- Never claim a metric, latency or security property that was not measured or tested. Reports come from scripts that read real results.
- No pickle, joblib or other executable model formats. Classifier weights are JSON.
- No raw sensitive values in the database, logs, SIEM events, incident text or documentation. Test data is synthetic and uses reserved domains and number ranges.
- Secrets come from environment variables only. Never commit `.env`. Never print secret values.
- Detectors, ML and any language model never authorise an action. Only the guard and OPA (deny-overrides) can allow a sensitive action. OPA unavailable means DENY for sensitive actions.
- Audit transaction 1 commits before any tool executes (INV-08).
- Every file read or write uses explicit `encoding="utf-8"`.

## Environment (Windows 11, PowerShell 5.1)

- Use `;` between commands. `&&` is not available in PowerShell 5.1.
- Backend virtual environment: `backend\.venv`, created with `uv` on Python 3.12.10. The base Python 3.12 install is missing its bundled pip wheel, so `python -m venv` cannot install pip. Do not repair the base install without asking.
- Interpreter: `backend\.venv\Scripts\python.exe`.
- Docker Desktop runs PostgreSQL, Redis and OPA. Do not reset Docker to factory defaults. If Docker shows a stale `dockerInference` socket error, ask the user before renaming `%LOCALAPPDATA%\Docker\run`.
- The Yubi project on the Desktop is a separate, finished project. Never modify it.

## Commands

Commands are added here as each phase lands. Only commands that have been run are listed.

- Traceability (documentation): `backend\.venv\Scripts\python.exe scripts\verify_traceability.py`
- Lint (run from `backend`, so the project config applies): `.venv\Scripts\python.exe -m ruff check . ..\scripts ..\clients`
- Unit tests (from `backend`): `.venv\Scripts\python.exe -m pytest tests/unit -q`
- Dashboard data drift: `backend\.venv\Scripts\python.exe scripts\export_dashboard_snapshot.py --check`, and the same for `export_probe_results.py` and `generate_datasets.py`
- Held-out evaluation: `backend\.venv\Scripts\python.exe scripts\evaluate_heldout.py`
- In-process latency: `backend\.venv\Scripts\python.exe scripts\load_test.py`
- Voice pipeline smoke test (Windows text-to-speech, no download): `backend\.venv\Scripts\python.exe scripts\voice_smoke_test.py`; with DeepVoiceGuard (kept outside the repository, see the README) add `--model $HOME\.voxguard\models\deepvoiceguard\RawNet_model.onnx --spoof-index 0 --window-seconds 4.0375`
- Voice detector evaluation (needs a model and a dataset you supply): `backend\.venv\Scripts\python.exe scripts\evaluate_voice.py --model <file.onnx> --list <labels.csv>`. Not run yet.

## Layout

See `docs/repository_structure.md`. Dependencies point inward: `api` calls `services`, which call the domain modules. Detection, privacy and risk scoring are pure functions with no database or network access.
