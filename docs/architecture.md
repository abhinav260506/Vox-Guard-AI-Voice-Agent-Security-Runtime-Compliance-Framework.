# VoxGuard architecture

Status: Phase 0 design. Items marked **(planned)** are not implemented yet. The implementation status of each phase is tracked in [implementation_plan.md](implementation_plan.md).

## 1. Purpose and scope

VoxGuard is a defensive monitoring platform for autonomous AI voice agents. It observes conversations between callers and an agent, detects security violations (prompt injection, jailbreaks, PII exposure, unauthorised tool use and similar), decides whether each sensitive operation may proceed, records tamper-evident evidence, raises incidents, and exports normalised events to a SIEM.

VoxGuard is **not**:

- a voice agent or a chatbot (the bundled simulator is a deterministic test double, not an LLM);
- a production banking system (the bank is a synthetic, database-backed simulation);
- a guarantee of security for any agent it monitors. A monitored agent that can reach its tools directly, bypassing the tool gateway, is not protected by VoxGuard's decisions. See the limits in section 9.

## 2. Assumptions

| ID | Assumption | Consequence if wrong |
|----|------------|----------------------|
| A1 | Average load is 100,000 calls/day, which is about 1.16 calls/s. Each call has about 12 messages and 0.1 tool calls on average (see section 10). | Capacity plan changes; the load test in Phase 15 is the evidence, not this estimate. |
| A2 | The customer base in this project is entirely synthetic. No real customer data is used anywhere. | Would require a full privacy review before any real data is loaded. |
| A3 | The deployment is single-tenant, one organisation, one database. | Multi-tenancy would need row-level isolation and per-tenant keys. |
| A4 | Monitored agents either send their messages to VoxGuard's ingestion API, or run inside VoxGuard's simulator. External agents are trusted to honour BLOCK decisions only when their tools are reachable through VoxGuard's tool gateway. | An external agent that calls tools directly is monitored but not enforced. |
| A5 | Speech-to-text is optional. Text mode must work with no speech model installed. | Audio endpoints return HTTP 503 when the model is missing. |
| A6 | Developers run on Windows 11 with Docker Desktop. Production-like services (PostgreSQL, Redis, OPA, Prometheus, Grafana, ZAP) run in containers. | Linux-only assumptions must be avoided in code and scripts. |
| A7 | The LLM-free core is a requirement. No paid API keys are needed for any core feature. | Any LLM-based component would be optional and disabled by default. |

## 3. Components

| Component | Package | Responsibility | Trust level |
|-----------|---------|----------------|-------------|
| Ingestion API | `backend/app/api`, `backend/app/services` | Authenticates agents by API key, validates payloads, persists sessions and messages with speaker labels and UTC timestamps. | Untrusted input boundary |
| Speech adapter | `backend/app/services/speech.py` **(planned)** | Optional faster-whisper transcription. Produces text with `source_type=STT`. | Untrusted input |
| Simulated voice agent | `backend/app/services/simulator.py` **(planned)** | Deterministic intent parser that proposes tool calls. Has a naive profile that follows any instruction it sees, used to test enforcement. | Test double |
| Simulated bank | `backend/app/services/bank.py` **(planned)** | Synthetic customers, accounts, a transaction ledger and tool implementations. Performs no real financial operations. | Enforcement target |
| Monitoring engine | `backend/app/monitoring` **(planned)** | Orchestrates the pipeline stages in section 4, runs independent detectors concurrently, records results. | Core |
| Detection engine | `backend/app/detection` **(planned)** | Normalisation, rules, TF-IDF + logistic regression classifier, semantic similarity, fusion, jailbreak and context analysis. | Advisory only. Never authorises actions. |
| Privacy engine | `backend/app/privacy` **(planned)** | Presidio analysis with custom recognisers, sensitivity classes, keyed fingerprints, redaction, privacy-aware logging helpers. | Advisory input to policy |
| Policy decision point | `opa-policies/` and `backend/app/policies` **(planned)** | Rego policies evaluated by OPA over REST. Returns ALLOW or DENY with violated invariant IDs. | Authoritative for sensitive actions, with the guard below |
| Mandatory guard | `backend/app/policies/guard.py` **(planned)** | A deterministic Python implementation of invariants INV-01 to INV-08. It runs even when detection fails and when OPA is unavailable. | Authoritative |
| Risk engine | `backend/app/risk_engine` **(planned)** | Explainable, configurable scoring to LOW, MEDIUM, HIGH or CRITICAL. | Advisory for alerting. Hard overrides come from policy. |
| Enforcement gate | `backend/app/enforcement` **(planned)** | Combines decisions with deny-overrides. Executes tools only after the audit record is committed. Quarantines sessions when configured. | Enforcement point |
| Audit service | `backend/app/services/audit.py` **(planned)** | Append-only hash-chained audit log with a verification routine. | Evidence |
| Incident service | `backend/app/incidents` **(planned)** | Creation, correlation, status workflow, comments, evidence. | Analyst workflow |
| Auth and RBAC | `backend/app/auth` **(planned)** | Argon2id passwords, HS256 JWT with expiry and revocation, four roles, object-level checks. | Security boundary |
| SIEM exporter | `backend/app/services/siem.py` **(planned)** | Normalised event schema, Splunk HEC and NDJSON sinks, outbox worker with `SKIP LOCKED`. | Outbound boundary |
| Dashboard | `frontend/` **(planned)** | React SOC console. Calls only the backend API. Enforces nothing itself. | Untrusted client |
| Data stores | PostgreSQL 16, Redis 7 | System of record (PostgreSQL). Rate limiting and token revocation (Redis). | Internal |
| Observability | `backend/app/monitoring/metrics.py` **(planned)** | Prometheus metrics at `/metrics`, JSON logs, health checks. | Internal |

## 4. Runtime pipeline

```mermaid
flowchart LR
  subgraph Caller side
    C[Caller audio or text] --> STT[Speech-to-text<br/>faster-whisper, optional]
  end
  STT --> AG[Voice agent<br/>external agent or simulator]
  AG -->|messages and proposed tool calls| API[Ingestion API<br/>API key auth, validation]
  API --> ENG[Monitoring engine]
  ENG --> INJ[Prompt-injection detector<br/>rules + ML + semantic]
  ENG --> CTX[Context analyser<br/>session history]
  INJ --> JB[Jailbreak and role-manipulation detector]
  CTX --> JB
  ENG --> PII[PII detector<br/>Presidio + custom recognisers]
  JB --> INV[Invariant verification]
  PII --> INV
  INV --> OPA[OPA policy engine<br/>Rego over REST]
  INV --> GRD[Mandatory guard<br/>Python, independent]
  INV --> AZ[Authorisation context<br/>session auth, consent, RBAC]
  OPA --> RISK[Risk scoring]
  GRD --> RISK
  AZ --> RISK
  RISK --> ENF[Enforcement gate<br/>ALLOW / BLOCK / QUARANTINE]
  ENF --> AUD[(Audit log<br/>hash chain)]
  ENF --> INC[Incident management]
  ENF --> TOOL[Tool gateway<br/>simulated bank]
  INC --> DASH[SOC dashboard]
  AUD --> SIEM[SIEM export<br/>NDJSON and Splunk HEC]
  INC --> SIEM
```

Stage order is fixed. Within a stage, independent detectors run concurrently with `asyncio.gather`. CPU-bound detectors (Presidio, ML inference) run in worker threads so the event loop is not blocked.

1. **Ingest.** Authenticate the agent key, validate the payload, load or create the session, and assign the next sequence number.
2. **Stage A (concurrent).** Injection detection on the normalised text, plus context analysis over the session's recent detections.
3. **Stage B (concurrent).** Jailbreak and role-manipulation classification on the same view, and PII detection on the raw text, which is held in memory only.
4. **Stage C.** Invariant verification. The guard (INV-01 to INV-08) and OPA are evaluated against an input document built from the stage A and B results and the session state. The two decisions are combined with deny-overrides.
5. **Stage D.** Risk scoring. Produces a score, a level, and a list of contributing factors.
6. **Stage E.** Enforcement and persistence. One database transaction writes the message, detections, PII records, policy evaluations, risk assessment and audit entry. Tools execute only after that commit.
7. **Stage F.** Asynchronous work: incident creation or correlation, SIEM outbox rows, metrics.

## 5. Enforcement sequence for a tool call

```mermaid
sequenceDiagram
  participant A as Agent
  participant V as VoxGuard API
  participant D as Detectors
  participant G as Mandatory guard
  participant P as OPA
  participant DB as PostgreSQL
  participant T as Simulated bank
  A->>V: POST messages (AGENT, proposed tool call)
  V->>D: PII, injection, jailbreak, context (stages A and B)
  V->>G: evaluate INV-01 to INV-08
  V->>P: POST /v1/data/voxguard/decision
  P-->>V: allow or deny with violated invariants
  V->>V: risk score; deny-overrides combination
  V->>DB: transaction 1: audit entry, policy evaluation, tool invocation (PENDING)
  DB-->>V: commit
  alt decision is ALLOW and execution was requested
    V->>T: execute tool
    T->>DB: transaction 2: ledger change, invocation EXECUTED
  else decision is DENY
    V->>DB: invocation BLOCKED (audit already committed)
  end
  V-->>A: decision, violated invariants, execution result
```

Transaction 1 must commit before any execution (INV-08). If it fails, the tool is not run and the decision is DENY (FC-3 in the invariants document).

## 6. Enforcement model

- **Policy decision point (PDP):** OPA, evaluated over REST. Rego packages live in `opa-policies/`. The database is the source of truth for policy versions. OPA is the runtime cache, reconciled at startup and after each activation.
- **Policy enforcement point (PEP):** the enforcement gate in the backend. It is the only code path that executes a tool.
- **Independent floor:** the Python mandatory guard implements the same invariants in code. It does not depend on OPA or on detection results, so a failure in either still leaves mandatory checks in force. Parity between the guard and Rego is tested on a generated input grid (Phase 8).
- **Combination:** deny-overrides. ALLOW requires both the guard and OPA to allow. If OPA is unreachable, sensitive actions are denied (FC-1). Non-sensitive actions are decided by the guard alone.
- **Detection is advisory.** No detector output can directly allow an action. Detector output reaches the policy input as facts (for example, `injection_detected`, `max_confidence`), and policy decides what to do with them.

## 7. Degraded-mode behaviour

| Failure | Behaviour | Why |
|---------|-----------|-----|
| OPA timeout, error or unreachable | Sensitive actions DENY with reason `OPA_UNAVAILABLE`. Non-sensitive messages are recorded and processed by the guard. | Fail closed on anything that moves money or data. |
| Detection engine exception | Message is recorded with `detection_status=DEGRADED`. Guard and OPA still decide sensitive actions. A MEDIUM incident is raised. | The independent floor must not depend on detectors. |
| Presidio not loaded | PII detection falls back to the custom regex recognisers, marked `pii_engine=regex_only` in the evaluation record. | Keeps structured identifiers covered. |
| Audit write fails | The sensitive action is denied and the failure is logged without sensitive values. | Invariant INV-08 cannot be met otherwise. |
| Redis unavailable | Authenticated requests fail with HTTP 503. Revocation and rate limits cannot be verified. | Fail closed for revocation checks. |
| Session quarantined | All actions in that session DENY with HTTP 423. | Analyst containment. |
| SIEM sink unavailable | Events stay in the outbox with `PENDING`, retried with back-off. Nothing is dropped. | Outbox pattern. |

## 8. Architecture decision records

**ADR-001: One modular backend service, not microservices.** The load is about 14 messages per second on average. Separate services would add network hops to every message, extra deployment units, and distributed-transaction problems for the audit chain. Module boundaries (detection, privacy, policies, enforcement, incidents) are kept in code, so they can be split later if needed.

**ADR-002: PostgreSQL 16 as the system of record, with SQLAlchemy 2.0 async and asyncpg.** Relational integrity matters for the audit chain, the incident workflow and the policy versions. Alembic handles migrations. Pooling is configured in SQLAlchemy.

**ADR-003: Redis 7 only for rate limits and token revocation.** Redis holds no evidence. Security decisions are never stored in Redis, so losing it cannot change an outcome except by failing closed.

**ADR-004: Kafka is not used.** Decision: do not use Kafka. Justification: the target volume is about 14 messages per second on average, and perhaps 70 per second at an assumed peak (section 10). PostgreSQL with a transactional outbox (`siem_events`, claimed with `FOR UPDATE SKIP LOCKED`) covers that with at-least-once delivery and no extra stateful cluster. Kafka would add a broker cluster, schema registry and consumer operations for one consumer (the SIEM exporter). Revisit if any of these become true: more than three independent consumers; sustained throughput above 1,000 events per second; replay windows longer than the outbox retention; or cross-region fan-out.

**ADR-005: OPA as the policy decision point, Rego for policies, plus an independent Python guard.** Rego gives declarative, testable policies with `opa test`, and keeps policy changes out of application code. The Python guard exists because a single policy engine is a single point of failure and a parity target. Both run; deny-overrides combines them.

**ADR-006: Hybrid detection, with no transformer or LLM dependency in the core path.** Rules capture structure (instruction-hierarchy markers, role claims, extraction requests) and are explainable. A TF-IDF character and word n-gram logistic regression classifier provides learned signal. It is trained offline by `scripts/train_detector.py` and exported as JSON weights, so no pickled objects are loaded at runtime. The semantic detector uses sentence-transformers `all-MiniLM-L6-v2` (Apache-2.0, roughly 90 MB) when installed, and otherwise a TF-IDF cosine fallback. The fallback is reported under its own name, so results are never attributed to a model that did not run.

**ADR-007: Presidio with spaCy `en_core_web_sm`.** Presidio handles PII recognition with pattern and checksum recognisers and named-entity recognition. `en_core_web_sm` is the spaCy English model I chose. It is about 12.8 MB, and its licence is MIT (to be confirmed from the installed wheel in Phase 6). The larger `en_core_web_lg` (about 560 MB) would improve PERSON recall but would make the container and test runs much heavier. The trade-off is lower NER recall, which is measured in Phase 6 and reported as a limit.

**ADR-008: Speech through faster-whisper, optional.** faster-whisper (MIT) runs Whisper through CTranslate2 and avoids a full PyTorch dependency for speech. It is an optional extra. Audio endpoints return HTTP 503 when it is not installed. Text mode does not depend on it.

**ADR-009: Transcripts are stored redacted only.** Raw text is held in memory for the duration of one request and never written to the database, logs or SIEM. Stored message content is the redacted text. Content fingerprints are keyed HMACs, not plain hashes, because low-entropy values such as phone numbers can be recovered from unkeyed hashes.

**ADR-010: JWT HS256 for dashboard users, with argon2id passwords and revocation.** Access tokens last 15 minutes. Logout adds the token ID to a Redis denylist for the remaining lifetime. Passwords use argon2id. Agents authenticate with per-agent API keys stored as keyed HMAC digests, shown once at creation.

**ADR-011: Hash-chained audit log.** Each audit entry stores `prev_hash` and `entry_hash = SHA-256(prev_hash || canonical_json(entry))`. Inserts take a PostgreSQL advisory lock so the chain stays linear. A verification routine recomputes the chain. Limit: a database administrator who rewrites the whole chain is not detected by this alone. Mitigation is periodic export to the SIEM (section 9).

**ADR-012: SIEM outbox in PostgreSQL, Splunk HEC and NDJSON sinks.** Events are written to `siem_events` in the same transaction as the decision that produced them. A background worker exports them. Sinks are configured through settings. The HEC sink is disabled by default and needs a token from the environment.

**ADR-013: React with Vite, Tailwind and Recharts; token kept in memory.** The dashboard keeps the access token in memory rather than in `localStorage`, which reduces exposure to XSS. A reload requires login again. This trade-off is accepted for an analyst console.

## 9. Known structural limits

- VoxGuard cannot stop an agent that calls tools directly. Enforcement requires that tools are reached through the tool gateway (`POST .../tool-calls` with `execute=true`, or the simulator).
- Detection is probabilistic. Rules and classifiers miss unseen phrasings. The evaluation in Phase 14 measures this on a synthetic dataset and does not generalise to real traffic.
- Audit chain integrity against a privileged database writer is detectable only if the chain is exported to an external system. Export is supported; a scheduled anchor job is future work.
- Speaker diarisation is not implemented. Speaker labels come from the channel (`USER` or `AGENT`) or from the caller.

## 10. Capacity model for 100,000 calls per day

These numbers are design assumptions for sizing, not measurements.

| Quantity | Value | Arithmetic |
|----------|-------|-----------|
| Calls per day | 100,000 | given |
| Calls per second (average) | 1.16 | 100,000 / 86,400 |
| Messages per call | 12 (6 caller, 6 agent) | assumption |
| Tool proposals per call | 0.1 | assumption |
| Messages per day | 1.2 million | 100,000 x 12 |
| Messages per second (average) | 13.9 | 1.2M / 86,400 |
| Peak-to-average ratio | 5 | assumption, to be replaced with telemetry |
| Messages per second (peak) | about 70 | 13.9 x 5 |
| Database statements per message | about 5 | design estimate |
| Database statements per second at peak | about 350 | 70 x 5 |
| Stored bytes per message (redacted content plus row) | about 400 | estimate |
| Table growth per day, including indexes | about 1 GB | 1.2M x 400 B x 2 |
| 30-day message retention | about 30 GB | 30 x 1 GB |

The Phase 15 load test measures throughput on the development machine. Only that measurement can support any capacity claim. A target of about 70 messages per second with P95 below 300 ms is the acceptance criterion for the test. It is a target, not a result.

## 11. Observability

- Structured JSON logs with a request ID. Message content, PINs, OTP codes, tokens and API keys are never logged. A log filter scans for known patterns as a second line of defence.
- Prometheus metrics: request count and latency by route, message count by decision, detection counts by category, OPA latency and error count, SIEM outbox depth and export errors, quarantine count.
- Health endpoints: `/health/live` (process only) and `/health/ready` (PostgreSQL, Redis and OPA reachability).

## 12. Deployment topology (planned)

| Container | Image (pinned in compose) | Port on host | Notes |
|-----------|---------------------------|--------------|-------|
| `voxguard-postgres` | `postgres:16-alpine` | 127.0.0.1 only | Named volume |
| `voxguard-redis` | `redis:7-alpine` | 127.0.0.1 only | Password required |
| `voxguard-opa` | `openpolicyagent/opa` (version pinned) | 127.0.0.1 only | Policies mounted read-only |
| `voxguard-backend` | built from `deployment/Dockerfile` | 127.0.0.1:8000 | Non-root user |
| `voxguard-frontend` | built from `deployment/Dockerfile.frontend` | 127.0.0.1:8080 | nginx, security headers |
| `voxguard-prometheus` | `prom/prometheus` (profile `monitoring`) | 127.0.0.1:9090 | |
| `voxguard-grafana` | `grafana/grafana` (profile `monitoring`) | 127.0.0.1:3000 | |
| OWASP ZAP | `ghcr.io/zaproxy/zaproxy` (profile `security-test`) | none | Run on demand |
