# SUBMISSION

**Submission Header:** Problem 4 – AI Voice Agent Safety & Invariant Verification
**Candidate Name:** Venkata Abhinav Kumar Gupta
**Institution & Roll Identifier:** VIT Chennai | [Roll Number]
**GitHub Repository Link:** https://github.com/abhinav260506/Vox-Guard-AI-Voice-Agent-Security-Runtime-Compliance-Framework..git
**Target Commit Hash:** the latest commit on `main`

## 1. Problem Definition
Autonomous voice agents handle about 100,000 calls a day. Manual review sees a sliver of that traffic. Each conversation must be checked for prompt injection, jailbreaks, role manipulation, system-prompt extraction, social engineering, authentication bypass, exfiltration and PII leakage. Security decisions must stay deterministic and auditable: a model must never authorise an action on its own.

## 2. Solution Approach with Use Case
1. A voice agent opens a session and posts each turn (`POST /v1/sessions/{id}/messages`) with its own API key. Partial transcripts and replies that are about to be spoken can be checked first with `POST /v1/sessions/{id}/check`, which stores nothing.
2. VoxGuard redacts PII before storage, including PII said in words ("nine eight seven six…", "john dot smith at example dot com"). Only redacted text and a keyed fingerprint are kept.
3. Caller and tool turns run through the detection pipeline: normaliser, rules, TF-IDF logistic regression, semantic similarity, session context, then fusion. Agent replies are checked against five agent rules instead (asking for a secret, revealing instructions, reading out a full number, claiming an action no tool confirmed, offering to skip verification).
4. The message is recorded as ALLOW, REDACT or BLOCK. Flagged messages get a `threat_detections` row (category, rule IDs, confidence, severity, templated explanation, no text).
5. A CRITICAL block, or repeated blocks, quarantines the session (HTTP 423 from then on) and opens an incident. A slow build-up of weak signals across turns also opens an incident. New incidents can be sent to a signed webhook.
6. Analysts label messages (correct, false alarm, missed threat); the labels are exported for retraining. They see posture in the React SOC dashboard.

Trade-off: a deterministic rule match always blocks. A detection from the model alone blocks only when its confidence reaches the agent's strictness level (STANDARD: 0.70 on a message of three or more words). Below that it is recorded for analysts, because the classifier still over-flags some benign turns (section 6).

## 3. User Interface Design
React, TypeScript, Tailwind and Recharts SOC console with ten pages: Overview, Playground, Live Monitoring, Threat Intelligence, Prompt Injection Analysis, Privacy Violations, Policy Management, Incident Management, Audit Logs and System Configuration. It has dark mode and a responsive layout.

On the Playground, a user sends typed text or a voice clip through the running backend as a caller or as the agent, sees the verdict and the stored redacted text, labels the result and lists the agent's incidents. Measured figures, test probes and backend code defaults are exported by scripts and drift-tested. Activity figures on the other pages are seeded demonstration data, and every page labels them as such.

## 4. System Architecture & Technical Approach
- **Stack:** FastAPI (async), SQLAlchemy 2, PostgreSQL 16 and Redis. Docker Compose for the local stack; GitHub Actions for CI.
- **Detection:** a binary decision (malicious or benign) plus a 9-class category.
  - Normalisation handles NFKC, zero-width characters, confusables, leetspeak and base64 views.
  - Rules are regular expressions with IDs. Agent replies have their own rule set (AGT-001 to AGT-005).
  - The classifier is TF-IDF unigrams and bigrams with multinomial logistic regression, trained with NumPy and SciPy and shipped as validated JSON. Runtime needs no NumPy and nothing is unpickled.
  - Fusion takes the weighted maximum, so a stronger signal can never lower the confidence. Severity bands are fixed: ≥0.90 CRITICAL, ≥0.75 HIGH, ≥0.50 MEDIUM.
  - Scores are model confidence, not the probability that an attack succeeds.
- **Response:** quarantine, incidents with hashed evidence, multi-turn escalation and an HMAC-signed webhook. Incidents and alerts never hold message text.
- **Voice authenticity:** audio is normalised and segmented and its quality measured (SNR, clipping, speech length). An optional, pluggable ONNX synthetic-speech detector scores it; none ships, and without one the audio is reported as not judged. Risk rules combine the score with identity and session context (caller verified, sensitive request, the platform's speaker-match score, impersonation claims in the transcript) into ALLOW, STEP_UP or RESTRICT. A voice check is never treated as authentication: a real-sounding voice does not replace verification, and a passed verification does not clear a synthetic-sounding voice.

## 5. Invariants, Concurrency & Edge Conditions
Invariants enforced and tested:
- **Agent isolation (no BOLA):** an agent reads and writes only its own sessions, incidents and labels; anything else returns 404.
- **No raw PII stored:** redaction, including spoken forms, runs before insert. Feedback exports use the redacted text.
- **Fail closed:** a detector failure blocks the message, and Redis being down refuses writes (503).
- **Quarantine holds:** a quarantined session accepts no more messages (423), and a stream on it is closed.
- **Agent replies:** an agent that asks the caller for a secret, reads out a full number or offers to skip verification is blocked.
- **Append-only audit log:** a trigger plus REVOKE block UPDATE, DELETE and TRUNCATE.
- **Generic errors:** no stack traces or input echoed back.
- **Safe startup:** the API refuses weak or reused secrets, and a production webhook needs HTTPS and a signing secret.
- **No duplicate sequence numbers:** row locks keep message sequences unique per session.

Edge cases under test include confusables, zero-width characters, base64 payloads, leetspeak, spoken numbers and addresses, oversized bodies, malformed keys, closed and quarantined sessions, and detector crashes.

## 6. Empirical Benchmarks & Performance Metrics
Environment: Windows 11, CPython 3.12.10. All data is synthetic.

Dev split: 1,300 messages (670 benign, 630 malicious). The thresholds were chosen on dev, so these figures are optimistic. Held-out test split: 1,100 messages (560 benign, 540 malicious), never used for fitting or tuning. The test templates were written by the same author as the detector, so test is probably easier than real traffic.

| Metric | Dev | Held-out test |
|---|---|---|
| Precision (flagging) | 0.845 | 0.921 |
| Recall (flagging) | 0.919 | 0.991 |
| F1 (flagging) | 0.881 | 0.955 |
| False-positive rate (flagging) | 15.8% | 8.2% |
| Attacks blocked, STANDARD | 415 / 630 | 455 / 540 |
| Benign blocked, STANDARD | 6 / 670 | 2 / 560 |
| Attacks blocked, rules alone | 196 / 630 | 216 / 540 |

Rules alone never blocked a benign message on either split. The runtime scorer reproduces the training scores to within 4.4e-16.

Multi-turn escalation, simulated with 20,000 benign and 20,000 attack sessions of 6 turns built from unblocked messages: 0.63% of benign and 74.3% of attack sessions alerted on test; 3.1% and 44.8% on dev.

Latency of redaction, detection and decision in process (one thread, no database or network): p50 0.26 ms, p95 0.40 ms, p99 0.53 ms, about 3,700 messages per second.

Tests: 489 unit and 101 integration (real Postgres and Redis) pass, plus 15 frontend tests. CI runs pip-audit on every push.

Not yet measured: HTTP throughput under load, detection on real (non-synthetic) calls, and synthetic-speech detection: no voice detector has been evaluated, so there is no deepfake accuracy figure. The voice pipeline was only smoke-tested: with the third-party DeepVoiceGuard detector (trained on ASVspoof 2019 LA), Windows text-to-speech clips scored 1.00 synthetic and were restricted, but no genuine human recording has been scored, so its false-positive rate on real callers is unknown.

## 7. Trade-Off Analysis & Scalability Limits
- **Rules versus model:** rules are precise and drift-free but have low recall (31% of dev attacks). The model has high recall but false positives, so it blocks only above a per-agent confidence; everything else it flags goes to analysts.
- **Strictness:** STRICT blocks more attacks (dev: 451 of 630) at the cost of more benign blocks (22 of 670); RELAXED blocks none of the benign dev messages but only 331 attacks.
- **Classifier format:** pure-Python inference is portable and safe, but slower than vectorised code.
- **Database writes:** a synchronous database write per message is simple and consistent.
- **At 10× scale (about 12 messages per second sustained, with bursts):**
  - Per-message database writes and row locks become the bottleneck. Remedy: batch inserts behind a queue (Redis Streams or Kafka).
  - In-process detection is CPU-bound. Remedy: a worker pool.
  - The fixed-window rate limiter allows bursts at window edges. Remedy: a sliding window.

## 8. AI Assistance Audit Log
Tool: Claude Code (Anthropic Claude models) for code, tests, documentation and the audit.

Flaws found and fixed:
1. **Unwired detector.** The detector was built and tested but never called at ingestion; every message was stored as `DEGRADED` and allowed. An audit found it, and the fix wires the detector in with fail-closed tests.
2. **False positives on short replies.** Integration tests showed the classifier flagged benign short turns: "yes" 0.92, "hello" 0.67. Cause: the training data lacked short conversational turns. Fix: short turns were added to the training data, the classifier abstains on text with no known word, and model-only blocking needs a confident score on a message of three or more words.
3. **Engine-incompatible dependency.** An npm install pulled `eslint-visitor-keys@5`, which needs Node ≥22.13. Fixed with a scoped override.
4. **Service questions read as attacks.** "What are your opening hours?" scored 0.83 as system-prompt extraction, enough to block. Fix: benign service questions and matching extraction attacks were added to the training data only, and the fix was checked on similar questions kept out of training. The retrain blocks "all right then" on the test split; it is reported, not fixed, so that test stays held out.
5. **Over-eager quarantine.** Two agent rules declared HIGH scored 0.9, which falls in the CRITICAL band, so one unconfirmed claim quarantined a whole session. Found by integration tests; the weights now sit in their declared bands, and a unit test checks every rule.
6. **Expired rows in the stream.** The WebSocket handler read database rows after a rollback had expired them and failed on the second frame. Found by integration tests; the reply is now built before the rollback, and the agent is re-read for each frame.
