# SUBMISSION

**Submission Header:** Problem 4 – AI Voice Agent Safety & Invariant Verification
**Candidate Name:** Venkata Abhinav Kumar Gupta
**Institution & Roll Identifier:** VIT Chennai | [Roll Number]
**GitHub Repository Link:** https://github.com/abhinav260506/Vox-Guard-AI-Voice-Agent-Security-Runtime-Compliance-Framework..git
**Target Commit Hash:** bf585d9b9f06d6f55ee5fb053923f5f243096ea0

## 1. Problem Definition
Autonomous voice agents handle about 100,000 calls a day. Manual review sees a sliver of that traffic. Each conversation must be checked for prompt injection, jailbreaks, role manipulation, system-prompt extraction, social engineering, authentication bypass, exfiltration and PII leakage. Security decisions must stay deterministic and auditable: a model must never authorise an action on its own.

## 2. Solution Approach with Use Case
1. A voice agent opens a session and posts each turn (`POST /v1/sessions/{id}/messages`) with its own API key.
2. VoxGuard redacts PII before storage. Only redacted text and a keyed fingerprint are kept.
3. Every message runs through the detection pipeline: normaliser, rules, TF-IDF logistic regression, semantic similarity, session context, then fusion.
4. The message is recorded as ALLOW, REDACT or BLOCK. Flagged messages get a `threat_detections` row (category, rule IDs, confidence, severity, templated explanation, no text).
5. Analysts see posture in the React SOC dashboard.

Trade-off: a message is blocked only when a deterministic rule matches, or when detection fails (fail closed). Detections from the model alone are recorded but not blocked, because the classifier over-flags short benign turns (see section 8).

## 3. User Interface Design
React, TypeScript, Tailwind and Recharts SOC console with nine pages: Overview, Live Monitoring, Threat Intelligence, Prompt Injection Analysis, Privacy Violations, Policy Management, Incident Management, Audit Logs and System Configuration. It has dark mode and a responsive layout.

Measured Phase 5 figures and backend code defaults are exported by a script and drift-tested. Activity figures are seeded demonstration data, and every page labels them as such.

## 4. System Architecture & Technical Approach
- **Stack:** FastAPI (async), SQLAlchemy 2, PostgreSQL 16 and Redis.
- **Detection:** a binary decision (malicious or benign) plus a 9-class category.
  - Normalisation handles NFKC, zero-width characters, confusables, leetspeak and base64 views.
  - Rules are regular expressions with IDs.
  - The classifier is TF-IDF unigrams and bigrams with multinomial logistic regression, trained with NumPy and SciPy and shipped as validated JSON. Runtime needs no NumPy and nothing is unpickled.
  - Fusion takes the weighted maximum, so a stronger signal can never lower the confidence. Severity bands are fixed: ≥0.90 CRITICAL, ≥0.75 HIGH, ≥0.50 MEDIUM.
  - Scores are model confidence, not the probability that an attack succeeds.

## 5. Invariants, Concurrency & Edge Conditions
Invariants enforced and tested:
- **Agent isolation (no BOLA):** an agent reads and writes only its own sessions; any other session returns 404.
- **No raw PII stored:** redaction runs before insert.
- **Fail closed:** a detector failure blocks the message, and Redis being down refuses writes (503).
- **Append-only audit log:** a trigger plus REVOKE block UPDATE, DELETE and TRUNCATE.
- **Generic errors:** no stack traces or input echoed back.
- **Safe startup:** the API refuses weak or reused secrets.
- **No duplicate sequence numbers:** row locks keep message sequences unique per session.

Edge cases under test include confusables, zero-width characters, base64 payloads, leetspeak, oversized bodies, malformed keys, closed and quarantined sessions, and detector crashes.

## 6. Empirical Benchmarks & Performance Metrics
Environment: Windows 11, CPython 3.12.10.

Dev split: 1,230 synthetic messages (600 benign, 630 malicious). The threshold was tuned on dev, so these figures are optimistic.

| Metric | Fused detector |
|---|---|
| Precision | 0.884 |
| Recall | 0.903 |
| F1 | 0.893 |
| False-positive rate | 12.5% |

Rules alone: precision 1.000, recall 0.232.

The runtime scorer reproduces the training scores to within 4.4e-16.

Tests: 316 unit and 78 integration (real Postgres and Redis) pass, plus 10 frontend tests. pip-audit finds no known vulnerabilities.

Not yet measured: a held-out evaluation set and a Locust load test.

## 7. Trade-Off Analysis & Scalability Limits
- **Rules versus model:** rules are precise and drift-free but have low recall. The model has high recall but false positives, so blocking stays rule-gated.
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
2. **False positives on short replies.** Integration tests then showed the classifier flags benign short turns: "yes" 0.92, "hello" 0.67. Cause: the training data lacks short conversational turns. Fix: blocking requires a rule match; model-only detections are logged. Retraining is pending.
   *Post-deadline update (2026-12-06, branch `post-deadline-docker` only; the figures in sections 2, 6 and 7 describe the submitted version):* short conversational turns were added to the training data, the classifier now abstains on text with no known word, and a model-only detection blocks when its confidence is at least 0.70 on a message of three or more words. On the dev split this blocks 424 of 630 attacks (rules alone: 196) and 3 of 670 benign messages. See the README for the current figures.
   *Post-deadline additions (2026-12-08, same branch):* spoken-form PII redaction, agent-reply rules, a held-out test split, automatic quarantine and incidents with a signed webhook, analyst feedback, per-agent strictness, multi-turn escalation, a partial-check endpoint and a Python client. These are not part of the submitted version. The README section "Post-deadline additions" lists them with their measured figures and limits.
3. **Engine-incompatible dependency.** An npm install pulled `eslint-visitor-keys@5`, which needs Node ≥22.13. Fixed with a scoped override.
