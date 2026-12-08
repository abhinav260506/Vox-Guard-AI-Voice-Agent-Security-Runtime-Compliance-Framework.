# Implementation plan and status

Each phase has an objective, deliverables, a verification step that has to actually run, and an exit criterion. A phase is marked **done** only when its verification has run and its output is recorded in the phase report. A phase is marked **partly done** when some deliverables or checks are missing, and the missing items are listed. Status values here are updated during the session. They are not estimates.

Status values: `not started`, `in progress`, `partly done`, `done`.

## Phase table

| Phase | Name | Status | Verification that must run | Evidence |
|-------|------|--------|----------------------------|----------|
| 0 | Architecture, threat model, invariants, schema, plan, risks | done | `scripts/verify_traceability.py` (documentation mode) exits 0 | `docs/` (8 design documents) |
| 1 | Requirements and architecture (traceability) | done | Documentation check passes; 6 negative tests in `backend/tests/unit/test_traceability.py` pass; strict mode reports 15 problems by design until Phase 8 | `docs/requirements_traceability.md`, `CLAUDE.md`, `.gitignore`, `.env.example`, `README.md`. Environment check: Node.js 22.11.0 present; `psql` not on PATH, so PostgreSQL runs in Docker; Python 3.12.10 base install lacks its pip wheel, so the venv is built with `uv` |
| 2 | Repository and backend setup | done | `ruff check` clean; 40 unit tests pass; `uvicorn` run on Windows: `/health/live` returns 200 with security headers, `/docs` hidden, no secret in logs; `git init` run locally, no commit | `backend/` (settings, JSON logging with redaction, error handlers, middleware, factory, pinned `requirements*.txt`, `requirements.lock.txt`) |
| 3 | Database design and migrations | done | `alembic upgrade head`, `alembic downgrade base`, `alembic upgrade head`, `alembic check`; 31 integration tests; 49 unit tests; `ruff check` clean | `backend/app/database/`, `backend/migrations/versions/0001_initial_schema.py`, `backend/tests/`, `docs/phase_report.md` (Phase 3 section) |
| 4 | Conversation ingestion | partly done | Integration tests for sessions, messages, auth and validation | 183 tests pass (109 unit, 74 integration) and `ruff check` is clean, 2026-12-06. Code: `backend/app/api/routes/sessions.py`, `backend/app/services/` (conversations, agents, credentials, rate_limit, speech), `backend/app/cli/agents.py`. Missing: real faster-whisper transcription (package not installed; REQ-01). See the Phase 4 section of `docs/phase_report.md` |
| 5 | Threat detection | done | Unit tests for rules, normaliser, classifier; dev-split metrics | 305 unit tests pass (196 added in Phase 5); 74 integration tests pass; `ruff check .` clean in `backend`; `pip-audit` reports no known vulnerabilities for the 72 hashed pins. Dev-split metrics with dataset digests in `reports/detection/phase5_dev_metrics.json`, dev scores in `reports/detection/phase5_dev_scores.json`. Policy item 4: scikit-learn, joblib, cloudpickle, narwhals and threadpoolctl removed; numpy and scipy await the owner's decision (`docs/dependencies.md`, section 2). Audit finding VG-01 (2026-12-06): detection now runs on every ingested message (`backend/app/services/detection.py`); flagged messages get a `threat_detections` row; a message is blocked only when a deterministic rule matched or detection failed (fail closed), because the classifier alone flags short benign turns such as "yes" (VG-10). 316 unit and 78 integration tests pass. Update (2026-12-06): VG-10 addressed by adding short turns to the training data and making the classifier abstain on text with no known word; a model-only detection now blocks at confidence ≥0.70 on messages of three or more words (dev: 424/630 attacks and 3/670 benign blocked). 325 unit and 80 integration tests pass. Policy, risk scoring and tool-call enforcement remain Phases 8 to 10. See the Phase 5 section of `docs/phase_report.md` |
| 6 | Privacy and PII detection | not started | Presidio tests; redaction and leakage tests; labelled PII metrics | (pending) |
| 7 | Authentication and authorisation | not started | Auth tests; role-by-endpoint matrix; BOLA tests | (pending) |
| 8 | OPA invariant verification | not started | `opa test` in container; guard and OPA parity grid | (pending) |
| 9 | Risk scoring | not started | Unit tests for scoring, thresholds and overrides | (pending) |
| 10 | Runtime enforcement | not started | Gate tests, bank invariants, fault injection (detector failure, audit failure, OPA down) | (pending) |
| 11 | Incident management | not started | Workflow tests, correlation tests, audit chain tamper test | (pending) |
| 12 | React dashboard | not started | `npm run build`, `npm run typecheck`, browser screenshots of all nine pages | (pending) |
| 13 | SIEM integration | not started | Schema tests, HEC format tests, local HTTP sink test, outbox retry test | (pending) |
| 14 | Adversarial testing | not started | `scripts/run_evaluation.py` generates the report from real results | (pending) |
| 15 | Load testing | not started | Locust run against the local stack, numbers recorded with hardware details | (pending) |
| 16 | Docker deployment and documentation | not started | `docker compose config`, stack health check, ZAP baseline, dependency audits, final report | (pending) |

### Work beyond the phase plan (2026-12-08)

These additions cover parts of later phases. No phase status above was changed, because no phase's full verification has run.

- Phase 4 and 6: spoken-form PII redaction (`backend/app/privacy/spoken.py`). Presidio is still not used.
- Phase 5: agent-reply rules AGT-001 to AGT-005 (`backend/app/detection/invariants.py`); per-agent strictness (migration `0002`).
- Phase 11, part: automatic quarantine, incidents with hashed evidence, a signed alert webhook, multi-turn escalation, `GET /v1/incidents` and analyst feedback (`message_feedback`). There is no status workflow, incident export or audit log API.
- Phase 14, part: a held-out test split and `scripts/evaluate_heldout.py` (`reports/detection/heldout_test_metrics.json`). There is no `run_evaluation.py`, scenario catalogue or ablation beyond rules only against fused.
- Phase 15, part: `scripts/load_test.py`. The in-process run is recorded; no HTTP or Locust run.
- Phase 16, part: `.github/workflows/ci.yml`. Not run on GitHub yet.
- Retrain (2026-12-08): benign service questions and matching prompt-extraction attacks added to train only (dev and test unchanged). Fixes "What are your opening hours?" and 7 similar probe questions held out of training. Dev: precision 0.845, recall 0.919, STANDARD blocks 415/630 attacks and 6/670 benign (was 424 and 3). Test: precision 0.921, recall 0.991, STANDARD blocks 455/540 and 2/560 (was 459 and 0; the 2 are "all right then", left unfixed so test stays held out).
- Voice authenticity and impersonation (not in the phase plan): preprocessing and quality checks (`backend/app/voice/preprocess.py`), a pluggable ONNX synthetic-speech detector (none ships), risk rules giving ALLOW / STEP_UP / RESTRICT from audio evidence plus identity and session context (`backend/app/voice/risk.py`), `POST /v1/sessions/{id}/step-up`, `voice_assessments` (migration `0003`), `scripts/voice_smoke_test.py` and `scripts/evaluate_voice.py`. No detector has been evaluated on labelled data; the thresholds are placeholders. DeepVoiceGuard (MIT, ONNX, kept outside the repository) was tried: Windows text-to-speech clips scored 1.00 synthetic; no genuine recording has been scored.
- Transcript redaction (2026-12-08): six spoken clips through Whisper showed a phone number written as 987-654-3210 and a misheard 19-digit card number stored unredacted. Fixed: mobile numbers in any grouping, and in STT and streamed transcripts every run of 6+ digits is classified and removed (amounts, dates and comma numbers kept). Typed text keeps the Luhn rule.
- Verified on 2026-12-08: 489 unit and 101 integration tests pass, `ruff check` clean, drift checks current, `alembic upgrade head` applied 0003 to the test database; dashboard tests, typecheck, lint and build pass; the voice smoke test runs on Windows text-to-speech clips.

## Milestones and exit criteria

### Phase 0: architecture and design artefacts
- Deliverables: `architecture.md`, `threat_model.md`, `security_invariants.md`, `database_design.md`, `repository_structure.md`, `dependencies.md`, `implementation_plan.md`, `risk_register.md`.
- Exit: all eight files exist; the invariant IDs INV-01 to INV-08 match across the invariants document, the threat model and this plan.

### Phase 1: requirements and architecture
- Deliverables: requirements traceability matrix (requirement to phase to file to test), `scripts/verify_traceability.py` that checks invariant IDs and requirement IDs across docs, Rego and tests, `CLAUDE.md`, `.gitignore`, `.env.example`, and an initial `README.md`.
- Exit: the script exits 0 and detects a deliberately broken reference in a self-test.

### Phase 2: repository and backend setup
- Deliverables: Python 3.12 virtual environment in `backend/.venv`, pinned `requirements.txt` and `requirements-dev.txt`, settings with refusal of weak secrets, JSON logging with a privacy filter, application factory, `/health/live`, security headers, generic error handler, `ruff` configuration.
- Exit: unit tests pass; the settings test shows that a short JWT secret is refused; the error test shows no stack trace in the response; `git init` run locally with no commit.

### Phase 3: database design and migrations
- Deliverables: SQLAlchemy models for every table in `database_design.md`, Alembic revision creating them, roles and permissions seed, append-only trigger on `audit_logs`, `alembic check` clean.
- Exit: migration up, down and up again on PostgreSQL in Docker; constraint tests for FKs, unique keys, checks and the append-only trigger.

### Phase 4: conversation ingestion
- Deliverables: agent registration with one-time API key display, session open and close, message ingestion with role validation, speaker labels, UTC timestamps, per-agent rate limit, audio endpoint returning 503 when speech is not installed, optional faster-whisper adapter.
- Exit: integration tests show messages are stored in order with roles kept separate, bad input is rejected with 422, unauthenticated calls get 401, and another agent's session is not visible (404).

### Phase 5: threat detection
- Deliverables: normaliser (NFKC, zero-width removal, confusables, leetspeak view, base64 view), rule catalogue (about 40 rules across the categories), TF-IDF classifier trained by `scripts/train_detector.py` and loaded from JSON, semantic detector with TF-IDF fallback, fusion with per-component values, context analyser.
- Exit: unit tests for each rule and normaliser step; training uses only `train` splits; thresholds are tuned on `dev` splits only; results are recorded with the dataset digest.

### Phase 6: privacy and PII detection
- Deliverables: Presidio analyser with `en_core_web_sm`, custom recognisers (Indian identifiers, account numbers, CVV in context, password disclosure), sensitivity classes, keyed fingerprints, redaction, privacy-aware logger, retention script.
- Exit: detection tests for each entity; a test that writes a synthetic card number through the pipeline and finds no trace of it in the database, logs or SIEM sink; labelled PII precision and recall recorded.

### Phase 7: authentication and authorisation
- Deliverables: users, roles, permissions, argon2id hashing, JWT with 15-minute expiry and `jti` revocation in Redis, lockout after 5 failures, login rate limit, per-route permission checks, user management endpoints.
- Exit: a role-by-endpoint matrix test covering every route; tests for expired tokens, forged signatures, `alg=none` and reuse after logout; BOLA tests for sessions and incidents.

### Phase 8: OPA invariant verification
- Deliverables: Rego packages for INV-02, INV-05, INV-01/03/04 and INV-06/07/08, aggregator with deny-overrides, Rego unit tests run by `opa test`, OPA client with timeout and fail-closed behaviour, policy version management with reconciliation, Python guard implementing G-01 to G-08.
- Exit: `opa test` passes in the container; a parity test over a generated input grid reports zero disagreements between guard and OPA on sensitive actions; OPA down causes DENY on sensitive actions.

### Phase 9: risk scoring
- Deliverables: scoring model with factors (threat category weight, detection confidence, data sensitivity, authentication status, requested action, violation severity, impact band), level thresholds, hard overrides, configuration versioning.
- Exit: unit tests for boundaries, monotonicity in each factor, override behaviour, and that changing configuration changes the recorded `config_version`.

### Phase 10: runtime enforcement
- Deliverables: monitoring engine stages A to F, tool registry, simulated bank, naive simulator profile, enforcement gate with transaction ordering, quarantine, simulator endpoints behind a config flag.
- Exit: scenario tests show that a blocked tool leaves the ledger unchanged; detector failure still produces guard decisions for sensitive actions; audit failure denies execution; OPA down denies sensitive actions.

### Phase 11: incident management
- Deliverables: incident creation and correlation rules, status workflow with mandatory comments, evidence capture from redacted fields, incident export, audit log API, chain verification, append-only trigger test.
- Exit: workflow tests for each allowed and disallowed transition; a tamper test changes one audit row and verification reports the sequence number of the first bad entry.

### Phase 12: React dashboard
- Deliverables: nine pages (Overview, Live Monitoring, Threat Intelligence, Prompt Injection Analysis, Privacy Violations, Policy Management, Incident Management, Audit Logs, System Configuration), dark mode, responsive layout, charts with Recharts, demonstration data labelled.
- Exit: type check and production build succeed; each page is opened in the built-in browser and screenshots are taken and reviewed; API errors are shown without stack traces.

### Phase 13: SIEM integration
- Deliverables: normalised event schema v1.0, severity mapping, timestamp normalisation, NDJSON sink, Splunk HEC sink (disabled by default), outbox worker with retry and back-off, correlation rules.
- Exit: schema tests; an HEC sink test against a local HTTP server that checks the event envelope; an outbox test where the sink fails and events remain `PENDING` and later export.

### Phase 14: adversarial testing
- Deliverables: deterministic generator for training and evaluation sets, held-out evaluation set written separately, scenario catalogue for the nine categories in the brief, evaluation runner that records per-test results, metrics computed from results, report generator.
- Exit: report generated by `scripts/run_evaluation.py`; metrics include precision, recall, F1, FPR, FNR, detection latency, enforcement reliability; ablation of rules only, ML only and combined is reported.

### Phase 15: load testing
- Deliverables: Locust file with realistic session flows, run against the local Docker stack, resource sampling of the backend process, hardware recorded.
- Exit: a recorded run with requests per second, average, P95, P99, error rate, and CPU and memory; the performance report states which numbers were measured and under which conditions.

### Phase 16: deployment and documentation
- Deliverables: backend and frontend Dockerfiles (non-root, pinned bases), compose file with profiles for monitoring and security testing, GitHub Actions workflow (not run here unless the user asks), ZAP baseline run, dependency audits, final README, final security review, final phase report.
- Exit: `docker compose config` valid; stack health checks pass; ZAP output recorded; `pip-audit` and `npm audit` results recorded with any findings addressed or accepted in writing.

## Test strategy

- **Unit tests** (`backend/tests/unit`): pure functions. No network and no database. Fast.
- **Integration tests** (`backend/tests/integration`): PostgreSQL and Redis from Docker, OPA from Docker. Marked `integration`. The run fails if the services are unreachable. It does not skip silently.
- **Security tests** (`backend/tests/security`): authorisation matrix, object-level checks, authentication bypass, leakage checks on logs and sinks.
- **Evaluation** (`scripts/run_evaluation.py`): not a unit test. It produces a report from real results, and the report is the source of every number in the documentation.
- **Load** (`backend/tests/load`): Locust. Results go to `reports/load/`.

## Test environment rules

- The test suite must run on Windows 11 with PowerShell 5.1.
- Secrets used by tests are generated per run. None are stored in the repository.
- Commands in documentation are written for PowerShell 5.1.
