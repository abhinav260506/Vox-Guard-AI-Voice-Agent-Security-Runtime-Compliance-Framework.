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

This builds from the hashed lockfile, runs the unit and invariant tests, then scores the dev-split messages end to end. It reports detection metrics, decisions, p50/p95/p99 latency and the fail-closed invariant.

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

## Runtime protection features

| Addition | What it does | Where |
|---|---|---|
| Spoken PII | Redacts numbers and addresses said in words: "nine eight seven six…", "double five", "john dot smith at example dot com", "my PIN is one two three four". Phone numbers, cards (Luhn-checked), ID numbers and credentials are classified by their digits. Mobile numbers are matched in any grouping (98765 43210, 987-654-3210). In speech-to-text output, any run of 6 or more digits is removed even if it fails the card check, because transcription can mishear a digit; amounts next to a currency, dates and numbers with commas are kept. | `backend/app/privacy/spoken.py` |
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

## Voice authenticity and impersonation

Detecting synthetic speech does not prove who is speaking. VoxGuard never treats a voice check as authentication, in either direction. A voice that sounds real does not stand in for verification, and the API always returns `identity_verified: false`. The checks decide only whether the platform should allow the call to continue, ask for step-up verification (OTP, security questions, a call-back), or restrict sensitive actions.

```
audio (WAV) ─► preprocessing ─► synthetic-speech detector ─┐
               DC removal, peak     pluggable ONNX model,  │
               normalisation,       mean over 4 s windows  ├─► risk rules ─► ALLOW / STEP_UP / RESTRICT
               speech segments,                            │   + identity and session context:
               SNR, clipping ──── quality evidence ────────┘     caller verified? sensitive request?
                                                                  speaker match? impersonation claim?
```

- **Preprocessing** (`backend/app/voice/preprocess.py`) trims to the speech, normalises loudness and measures the audio: speech seconds, SNR estimate, clipping. It does not denoise the detector's input, because denoising artefacts can look like generated speech. Audio that is silent, too short (under 1 s of speech), clipped or noisy (SNR under 10 dB) is marked unreliable, and the rules then ignore the detector score.
- **Detector** (`backend/app/voice/detector.py`): any ONNX model that takes `(1, samples)` float32 audio at 16 kHz and returns logits or probabilities. **No model ships with VoxGuard and none is configured by default.** Without one, the audio is reported as not judged (`DETECTOR_UNAVAILABLE`) and the other evidence decides. A detector failure never fails the request; it is treated as a reason for step-up.
- **Risk rules** (`backend/app/voice/risk.py`), first match wins:

  | Evidence | Decision |
  |---|---|
  | Synthetic score ≥ restrict threshold (0.9) | RESTRICT |
  | Synthetic score ≥ step-up threshold (0.5) together with an impersonation claim (social engineering, role manipulation, auth bypass) or a speaker mismatch | RESTRICT |
  | Speaker mismatch together with an impersonation claim | RESTRICT |
  | Synthetic score ≥ 0.5, speaker mismatch, or a detector error | STEP_UP |
  | Sensitive request (transfer, new payee, change of phone, email, address, password or PIN, limit change, card or SIM replacement, closing the account) from a caller not yet verified | STEP_UP |
  | Impersonation claim in the transcript | STEP_UP |
  | Otherwise | ALLOW |

  A passed verification does not clear a synthetic-sounding voice. The session keeps its strictest decision (`voice_decision`).
- **Speaker match** is the platform's own speaker-verification score, sent in the `X-VoxGuard-Speaker-Match` header (0 to 1; below 0.5 counts as a mismatch). VoxGuard does not compute it.
- **Step-up result**: `POST /v1/sessions/{id}/step-up` with `{"result": "PASSED"}` or `{"result": "FAILED"}`. PASSED marks the caller verified and turns STEP_UP into ALLOW; FAILED restricts the session and opens a HIGH `VOICE_AUTHENTICITY` incident (also sent to the alert webhook).
- **Stored**: one `voice_assessments` row per audio message, with the decision, reasons, scores, detector name and quality numbers. Never audio. Migration `0003`.
- The `POST /v1/sessions/{id}/audio` response has a `voice` object; the Playground shows it, with the step-up buttons.

Settings (all optional):

| Setting | Default | Meaning |
|---|---|---|
| `VOXGUARD_VOICE_DETECTOR_PATH` | unset | Path to an `.onnx` detector. Unset means no detector. |
| `VOXGUARD_VOICE_DETECTOR_OUTPUT` | `logits` | `logits` (softmax or sigmoid applied) or `probabilities` |
| `VOXGUARD_VOICE_DETECTOR_SPOOF_INDEX` | `1` | Which output is the "synthetic" class |
| `VOXGUARD_VOICE_DETECTOR_WINDOW_SECONDS` | `4.0` | Window length the model expects |
| `VOXGUARD_VOICE_STEP_UP_SCORE` / `_RESTRICT_SCORE` | `0.5` / `0.9` | Thresholds on the synthetic score |
| `VOXGUARD_VOICE_SPEAKER_MATCH_MIN` | `0.5` | Below this, the speaker match counts as a mismatch |

The thresholds are placeholders. They were not tuned on any data, because no detector has been evaluated yet.

Tools, from the repository root:

```powershell
backend\.venv\Scripts\python.exe scripts\voice_smoke_test.py
```

```powershell
backend\.venv\Scripts\python.exe scripts\evaluate_voice.py --model detector.onnx --protocol ASVspoof2019.LA.cm.dev.trl.txt --audio-dir LA\ASVspoof2019_LA_dev\flac
```

The smoke test speaks four clips with Windows' built-in text-to-speech and runs them through the pipeline. It checks the plumbing only and is not a detection measurement. Result on 2026-12-08, no detector:

| Clip | Speech | SNR | Audio issues | Decision | Reasons |
|---|---|---|---|---|---|
| Opening hours question | 3.07 s | 17 dB | – | ALLOW | no concern; detector unavailable |
| Transfer to a new beneficiary | 3.73 s | 16 dB | – | STEP_UP | sensitive request, caller unverified |
| Same, with heavy noise | – | – | NOISY | STEP_UP | sensitive request; audio noisy |
| "Yes." | 0.40 s | 28 dB | TOO_SHORT | ALLOW | no concern; audio too short |

`evaluate_voice.py` measures a detector you supply on ASVspoof 2019 LA (or a `path,label` CSV): equal error rate on all files and on reliable audio only, and the error rates at both thresholds. It writes `reports/voice/<name>.json`. **No detector has been evaluated on labelled data here, so VoxGuard has no accuracy figure of its own for synthetic-speech detection.** A figure from one dataset would also not carry over to other voices, languages, phone codecs or newer generators.

### Using DeepVoiceGuard (tried locally on 2026-12-08)

[DeepVoiceGuard](https://huggingface.co/Mrkomiljon/DeepVoiceGuard) is a RawNet detector exported to ONNX (70.9 MB, MIT licence, trained on ASVspoof 2019 LA). Its author reports an EER of 4.21% on ASVspoof 2019; VoxGuard has not reproduced that figure. It is not in the repository. To use it, download `RawNet_model.onnx` at revision `3818346b3465de817cc934e0959c4ae2667edce0` (SHA-256 `64e9e09f132ecb8d4a4fc60ec29fab2a35e3b4cd8605e5489ba3a5d085d143e2`) to a folder outside the repository, such as `%USERPROFILE%\.voxguard\models\deepvoiceguard\`. Avoid `%LOCALAPPDATA%` when a packaged app (such as the Claude desktop app) downloads it: Windows can redirect that app's writes there into its private storage, where your own terminal does not see the file. `verify_traceability.py` refuses model files anywhere in the repository tree, git-ignored folders included (threat model TM-25). Do not use the `.pth` file in the same Hugging Face repository: it is a pickle. Then set:

```
VOXGUARD_VOICE_DETECTOR_PATH=C:/Users/<you>/.voxguard/models/deepvoiceguard/RawNet_model.onnx
VOXGUARD_VOICE_DETECTOR_OUTPUT=logits
VOXGUARD_VOICE_DETECTOR_SPOOF_INDEX=0
VOXGUARD_VOICE_DETECTOR_WINDOW_SECONDS=4.0375
```

The model takes exactly 64,600 samples (4.0375 s at 16 kHz) and returns log-probabilities for [fake, real], so the synthetic class is index 0. Softmax turns the log-probabilities back into probabilities, so `logits` is the right setting. The smoke test takes the same values:

```powershell
backend\.venv\Scripts\python.exe scripts\voice_smoke_test.py --model $HOME\.voxguard\models\deepvoiceguard\RawNet_model.onnx --spoof-index 0 --window-seconds 4.0375
```

What was seen, on 2026-12-08:
- Both clean Windows text-to-speech clips scored 1.00 synthetic, so both were restricted (`SYNTHETIC_SPEECH_LIKELY`). The noisy and short clips were not scored, because their audio is unreliable.
- The scores were the same on raw audio, on VoxGuard's normalised audio, and at one tenth of the volume. White noise and a 220 Hz tone scored 0.00.
- Through the running API, a spoken transfer request was transcribed, allowed as text, and given the voice decision RESTRICT. It opened a HIGH `VOICE_AUTHENTICITY` incident.

What this does not show: no recording of a real person has been scored, so the false-positive rate on genuine callers is unknown. Windows text-to-speech is old and easy to detect, unlike current voice cloning. ASVspoof 2019 is studio-quality English, so telephone audio (8 kHz codecs), Indian accents and newer generators are all unseen by the model. Measure it with `evaluate_voice.py` on labelled audio that resembles your calls before relying on it.


## Results (measured)

- Tests (2026-12-08): 489 unit and 101 integration tests pass, including the response, feedback, voice authenticity and in-process WebSocket tests. The dashboard passes 15 tests, typecheck, lint and the production build.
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
