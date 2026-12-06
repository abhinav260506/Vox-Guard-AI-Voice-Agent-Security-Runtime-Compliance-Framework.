# VoxGuard – AI Voice Agent Security & Runtime Compliance Framework

Yubi Campus Challenge, **Problem 4: AI Voice Agent Safety & Invariant Verification**. See [SUBMISSION.md](SUBMISSION.md).

## Architectural execution flow

```
Voice agent ──POST /v1/sessions/{id}/messages (API key)──► FastAPI
  → PII redaction (only redacted text stored)
  → Detection pipeline: normaliser → rules → TF-IDF LR → semantic → session context → fusion
  → Decision: ALLOW / REDACT / BLOCK (rule match or detector failure blocks; fail closed)
  → PostgreSQL: conversation_messages, threat_detections, append-only audit_logs
  → React SOC dashboard (9 pages)
```

## Repository layout

| Required | Location in this repo |
|---|---|
| `src/` | `backend/app/` (API, detection, privacy, services, database), `frontend/src/` (dashboard) |
| `tests/` | `backend/tests/unit`, `backend/tests/integration`, `frontend/src/dashboard.test.ts` |
| Pinned lockfile | `backend/requirements.lock.txt` (sha256 hashes), `frontend/package-lock.json` |
| Docs | `docs/` (architecture, threat model, invariants, database design, risks) |

## One-command execution

```powershell
docker build -t voxguard . && docker run --rm voxguard
```

This builds from the hashed lockfile, runs 316 unit and invariant tests, then scores the 1,230 sample messages end to end. It reports detection metrics, decisions, p50/p95/p99 latency and the fail-closed invariant.

Measured on 2026-12-06: build 38 s cold, run 4 s.

## Run commands

Detector unit tests and invariants. No database is needed.

```powershell
cd backend
python -m venv .venv
.venv\Scripts\python.exe -m pip install --require-hashes -r requirements.lock.txt
.venv\Scripts\python.exe -m pytest tests/unit -q
```

Full stack: the API with PostgreSQL and Redis, plus the integration tests.

```powershell
python scripts/bootstrap_local.py
docker compose --env-file .env -f deployment/docker-compose.yml up -d
cd backend
.venv\Scripts\python.exe -m alembic upgrade head
.venv\Scripts\python.exe -m pytest tests/integration -q
.venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000 --no-server-header
```

Dashboard:

```powershell
cd frontend
npm ci
npm run build
npm run preview
```

The dashboard is served at http://127.0.0.1:4173.

## Results (measured)

- Tests: 316 unit and 78 integration pass. The dashboard passes 10 tests, typecheck, lint and the production build.
- Detector on the synthetic dev split: precision 0.884, recall 0.903, F1 0.893, false-positive rate 12.5%. The threshold was tuned on dev, so these figures are optimistic.

## Status and limits

Implemented:
- Hardened ingestion API.
- Detection on every message, with fail-closed enforcement.
- PostgreSQL schema with an append-only audit table.
- Dashboard: demonstration data is labelled; Phase 5 metrics are real.

Not yet implemented:
- User JWT and RBAC.
- OPA/Rego policies.
- Tool-call enforcement.
- Incidents and SIEM export.
- Presidio.
- Load testing.
- An application Dockerfile.

Phase status is in [docs/implementation_plan.md](docs/implementation_plan.md).
