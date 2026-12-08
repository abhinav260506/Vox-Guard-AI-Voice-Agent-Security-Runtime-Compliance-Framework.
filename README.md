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

Optional speech-to-text, for audio uploads (about 150 MB of packages plus a 145 MB Whisper model downloaded on first use):

```powershell
cd backend
.venv\Scripts\python.exe -m pip install -r requirements-speech.txt
```

Then set `VOXGUARD_SPEECH_ENABLED=true` and `VOXGUARD_MAX_BODY_BYTES=1048576` in `.env` and restart the API.

To get an agent API key (printed once), run this from `backend`:

```powershell
.venv\Scripts\python.exe -m app.cli.agents create --agent-key my-agent-1 --name "My agent" --channel VOICE
```

Dashboard:

```powershell
cd frontend
npm ci
npm run build
npm run preview
```

The dashboard is served at http://127.0.0.1:4173.

On its **Playground** page, a user pastes an agent key and then types a message or uploads a voice clip (WAV, MP3, M4A or OGG, up to about 30 s). The browser converts the clip to 16 kHz WAV. The backend transcribes it with faster-whisper and runs the same detection. The page then reports one of three verdicts, with the stored, redacted transcript and what the detector found:
- **Not valid:** the message was blocked.
- **Suspicious:** flagged at medium severity or above, but not blocked (very short, or not confident enough). It is recorded for an analyst.
- **Legitimate:** nothing was flagged, or only a weak low-severity signal, which the page mentions.

Measured on 2026-12-06 with CPU only:
- About 4–6 s per short clip.
- A spoken prompt injection was transcribed word for word and blocked.
- A spoken e-mail address was not redacted then. Whisper writes "at" as a word, so the text PII patterns missed it. Spoken-form redaction (below) now covers this; it is unit-tested on transcript-style text but has not been re-measured with Whisper.

The Playground also has:
- A speaker selector. A **Voice agent** reply is checked against the agent rules, not the attack detectors.
- Feedback buttons on each result (**Correct**, **False alarm**, **Missed threat**). The labels are stored for retraining.
- A quarantine banner when a message locks the session.
- The agent's incidents list.

The other pages are laid out as a security operations console:
- **Overview:** severity tiles, a threat trend over 24 h or 7 days, the ALLOW / REDACT / BLOCK split, agent health and live backend health.
- **Live Monitoring:** an event stream with filters; select an event to see why it was allowed or blocked.
- **Prompt Injection Analysis:** 19 test inputs run through the real detector: 15 caller turns and 4 agent replies. For each, the page shows the speaker, the input, the category, the explanation, the sanitised text and the final decision. 18 of 19 pass. One is flagged but not blocked (PRB-006, urgency social engineering, below the blocking confidence). `scripts/export_probe_results.py` writes this data, and a unit test checks that it is current. The page also shows the held-out evaluation.
- **Policy Management:** for each denied action, which policy, rule and invariant denied it, and why.
- **Incident Management:** a case board with evidence, affected sessions, a timeline and analyst actions.
- **Audit Logs:** search, filters, an hourly histogram and expandable JSON rows with the hash chain.

Except for Prompt Injection Analysis, the Playground, System Configuration and backend health, these pages use demonstration data, and each one says so. Analyst actions change only the page in front of you. Message decisions are ALLOW, REDACT or BLOCK. Quarantine applies to a whole session, not to one message (see below).

## Post-deadline additions (branch `post-deadline-docker`)

None of this is in the submitted version. The figures in SUBMISSION.md describe the submitted version.

| Addition | What it does | Where |
|---|---|---|
| Spoken PII | Redacts numbers and addresses said in words: "nine eight seven six…", "double five", "john dot smith at example dot com", "my PIN is one two three four". Phone numbers, cards (Luhn-checked), ID numbers and credentials are classified by their digits. | `backend/app/privacy/spoken.py` |
| Agent reply rules | AGENT turns are checked against five rules: asking the caller for a secret (AGT-001), revealing instructions (AGT-002), reading out a full number or secret (AGT-003), claiming a money or account action no TOOL turn confirmed in the last 3 messages (AGT-004), and offering to skip verification (AGT-005). The attack detectors no longer run on AGENT turns. | `backend/app/detection/invariants.py` |
| Held-out test split | A test split written separately from train and dev, never used for fitting or tuning. | `datasets/*/test.jsonl`, `scripts/evaluate_heldout.py` |
| Automatic response | A CRITICAL block, or 3 blocked messages, quarantines the session: later messages get HTTP 423. Each quarantine, critical detection or escalation opens an incident with hashed evidence and no message text. | `backend/app/services/response.py` |
| Alert webhook | New incidents are POSTed to `VOXGUARD_ALERT_WEBHOOK_URL`, signed with HMAC-SHA256 (`X-VoxGuard-Signature`) when `VOXGUARD_ALERT_WEBHOOK_SECRET` is set. Production requires HTTPS and a secret. The body works as a Slack incoming webhook. | `backend/app/services/alerts.py` |
| Multi-turn escalation | An incident opens when at least 3 of the last 6 caller and tool turns score 0.30 or more and their scores add up to 1.5. It never blocks a message. | `backend/app/services/response.py` |
| Analyst feedback | `PUT /v1/sessions/{id}/messages/{seq}/feedback` with `CORRECT`, `FALSE_POSITIVE` or `MISSED_THREAT`. The export writes redacted, labelled messages in the dataset format for retraining. | `backend/app/services/feedback.py` |
| Per-agent strictness | `RELAXED` (model blocks at 0.85, 4+ words), `STANDARD` (0.70, 3+ words, the default) or `STRICT` (0.60, 3+ words). Rule matches block at every level. | `backend/app/services/detection.py` |
| Partial checks and streaming | `POST /v1/sessions/{id}/check` checks text and stores nothing: use it for partial transcripts, or for a reply before it is spoken. `WS /v1/sessions/{id}/stream` takes partial and final frames. | `backend/app/api/routes/stream.py` |
| Incidents API | `GET /v1/incidents`: the calling agent's incidents, newest first. | `backend/app/api/routes/incidents.py` |
| Python client | One file, standard library only, plus a scripted voice-agent example. | [clients/python](clients/python/README.md) |
| CI | GitHub Actions: lint, unit and integration tests, generated-file drift checks, `pip-audit`, and the frontend checks. | `.github/workflows/ci.yml` |

The database changes are in migration `0002` (agent strictness, per-message threat score, `message_feedback` table). Run `alembic upgrade head` after pulling.

New commands, run from `backend`:

```powershell
.venv\Scripts\python.exe -m app.cli.agents create --agent-key my-agent-1 --name "My agent" --channel VOICE --strictness STRICT
.venv\Scripts\python.exe -m app.cli.agents set-strictness --agent-key my-agent-1 --strictness RELAXED
.venv\Scripts\python.exe -m app.cli.feedback export --out ..\datasets\feedback.jsonl
```

From the repository root:

```powershell
backend\.venv\Scripts\python.exe scripts\evaluate_heldout.py
backend\.venv\Scripts\python.exe scripts\load_test.py
```

The WebSocket route needs a WebSocket package for uvicorn (`websockets` or `wsproto`). Neither is in the lockfile yet, so `uvicorn` refuses WebSocket connections. The route is tested in-process; `/check` works without it.


## Results (measured)

- Tests (2026-12-08): 427 unit and 95 integration tests pass, including the response, feedback and in-process WebSocket tests. The dashboard passes 15 tests, typecheck, lint and the production build.
- Training data: synthetic only, from `scripts/generate_datasets.py`. Train has 1,980 attacks and 2,120 benign messages; dev has 630 and 670. Short replies ("yes", "hello", "thank you") are included, so the classifier no longer flags them. Since 2026-12-08, train also has questions about the bank's own terms ("What are your charges for…?") and a few prompt-extraction attacks worded the same way, because the classifier had flagged "What are your opening hours?" (0.83) as prompt extraction.
- Detection on the dev split (flagged for analysts): precision 0.845, recall 0.919, F1 0.881, false-positive rate 15.8% (before the 2026-12-08 retrain: 0.836, 0.908, 0.871, 16.7%).
- Blocking on the dev split: a message is blocked when a rule matches, or when the model's confidence is at least 0.70 on a message of three or more words. That blocks 415 of 630 attacks (66%; rules alone block 196) and 6 of 670 benign messages (0.9%). Before the retrain it blocked 424 and 3. All 6 are variants of one deliberately hard benign message ("share the statement … with my accountant at her official address"), which now scores about 0.72.
- The thresholds were chosen on dev, so these figures are optimistic. They describe this synthetic data, not real calls.
- Held-out test split (1,100 messages, never used for fitting or tuning; `reports/detection/heldout_test_metrics.json`): flagging precision 0.921, recall 0.991, false-positive rate 8.2%. With the STANDARD policy, 455 of 540 attacks (84%) and 2 of 560 benign messages are blocked; STRICT blocks 489 and 5. Before the retrain: 0.912, 0.993, 9.3%; STANDARD blocked 459 and 0. The 2 benign blocks are "all right then" and "All right then." (0.72). They were found on the test split, so they are reported here and were not fixed: fixing them from test data would make test no longer held out. The test templates were written by the same people as the detector, so test is probably easier than real traffic; dev, where recall is 0.919, may be the more realistic figure.
- Escalation, simulated with 20,000 benign and 20,000 attack sessions of 6 turns each, built from messages that were not blocked: 0.63% of benign and 74.3% of attack sessions alerted on test; 3.1% and 44.8% on dev.
- Detection latency, in process (redaction, detection and decision; no database or network), one thread on the development laptop: p50 0.26 ms, p95 0.40 ms, p99 0.53 ms, about 3,700 messages per second. HTTP throughput has not been measured.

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
- Incident workflow in the dashboard (incidents are opened by the API, and listed in the Playground; the Incident Management page still uses demonstration data) and SIEM export.
- Presidio.
- HTTP load testing (`scripts/load_test.py --mode http` exists but has not been run).

Phase status is in [docs/implementation_plan.md](docs/implementation_plan.md).
