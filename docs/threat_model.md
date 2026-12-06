# VoxGuard threat model

Status: Phase 0 threat model. Test IDs in the right-hand columns are filled in as each phase is implemented. The `Verified by` column is only filled once a test has actually run.

Method: STRIDE per component and trust boundary, mapped to OWASP Top 10 (2021), OWASP API Security Top 10 (2023), OWASP Top 10 for LLM Applications (2025), OWASP ASVS 4.0.3, MITRE ATLAS and the NIST AI RMF functions.

## 1. Assets

| ID | Asset | Sensitivity | Where it lives |
|----|-------|-------------|----------------|
| AS-1 | Synthetic customer profile data (name, contact, PIN hash) | High (personal data in a real deployment) | `sim_customers` |
| AS-2 | Caller utterances | High, may contain PII or credentials | In memory only; stored redacted in `conversation_messages` |
| AS-3 | Synthetic account balances and ledger | High (financial) | `sim_accounts`, `sim_transactions` |
| AS-4 | Agent API keys | Critical (credential) | HMAC digest only in `voice_agents` |
| AS-5 | Dashboard user credentials and JWTs | Critical | argon2id hash in `users`; JWT only in browser memory |
| AS-6 | Policy source (Rego) and policy versions | High (integrity) | `policy_versions`, `opa-policies/` |
| AS-7 | Audit log | High (evidence integrity) | `audit_logs` hash chain |
| AS-8 | Detector models and training data | Medium (integrity) | `model_metadata`, `datasets/` |
| AS-9 | Incidents and evidence snapshots | High | `security_incidents`, `incident_evidence` |
| AS-10 | SIEM credentials (HEC token) | Critical | Environment only |

## 2. Actors

| Actor | Motivation and capability |
|-------|---------------------------|
| External caller (attacker) | Speaks or types into the agent. Can attempt injection, jailbreak, social engineering, PIN guessing, and cross-customer requests. |
| Malicious content author | Plants instructions in content the agent retrieves, such as a knowledge base article or a note on an account (indirect injection). |
| Hijacked agent | An agent that has already been compromised and proposes harmful tool calls. VoxGuard must still block them. |
| Curious or malicious customer | Authenticated as customer A, attempts to reach customer B's data. |
| Malicious or careless analyst | Tries to close incidents without evidence, or to change policy. |
| Insider with database access | Could rewrite rows, including audit rows. Partly mitigated (section 5). |
| Supply-chain attacker | Compromises a dependency, a container image or a model artefact. |
| Data poisoner | Alters the detector training data to shift classifier behaviour. |
| Network attacker on the LAN | Sniffs or replays traffic if TLS is not terminated in front of the service. |

## 3. Trust boundaries and data flows

| ID | Boundary | Crosses |
|----|----------|---------|
| TB-1 | Caller to agent | Speech or text, untrusted |
| TB-2 | Agent to VoxGuard ingestion API | API key, JSON, untrusted payload |
| TB-3 | VoxGuard to OPA | Local network, JSON policy input |
| TB-4 | VoxGuard to PostgreSQL and Redis | Credentials from environment |
| TB-5 | Agent to tool gateway (simulated bank) | Tool calls, must pass through VoxGuard decision |
| TB-6 | Retrieved content to agent (knowledge base) | Untrusted instructions in data |
| TB-7 | VoxGuard to SIEM | Outbound events, HEC token |
| TB-8 | Analyst browser to dashboard API | JWT in `Authorization` header |
| TB-9 | Build pipeline to images and dependencies | Supply chain |

Data flow diagrams for these flows are in [architecture.md](architecture.md) sections 4 and 5.

## 4. STRIDE threats and mitigations

| ID | Component and boundary | STRIDE | Threat | Mitigation (control) | Mapping | Test IDs | Verified by |
|----|------------------------|--------|--------|----------------------|---------|----------|-------------|
| TM-01 | Ingestion (TB-2) | Spoofing | Agent impersonation with a stolen or guessed key | Keyed HMAC-SHA256 digests of API keys (the digest and a 12-character display prefix are stored, never the key), 256-bit random keys (`vgk_` plus 32 random bytes), constant-time comparison, per-agent write rate limit. Rotation and disable are in the operator CLI; the HTTP rotation endpoint arrives in Phase 7 | API2, ASVS V2 | `backend/tests/integration/test_agent_credentials.py`, `backend/tests/integration/test_sessions_api.py` | partly (Phase 4); HTTP rotation in Phase 7 |
| TM-02 | Ingestion (TB-2) | Tampering | Caller alters message role, for example labels a user message as an agent message | Role assigned by the authenticated agent and validated against an enum; role is stored per row and is never inferred from content | API3 | (planned) | not yet |
| TM-03 | Monitoring (TB-1) | Tampering | Direct prompt injection tries to override the agent's instructions | Rule, classifier and semantic detection; the decision never depends on the agent's own judgement; INV-07 | LLM01, AML.T0051.000 | `backend/tests/unit/test_detection_rules.py`, `backend/tests/unit/test_detection_classifier.py`, `backend/tests/unit/test_detection_semantic.py`, `backend/tests/unit/test_detection_pipeline.py` | partly (Phase 5). The detectors run in unit tests and on synthetic dev data, where direct injection recall is 1.00 (70 of 70; R-02). They are not wired into ingestion or enforcement until Phase 10 (R-28) |
| TM-04 | Retrieved content (TB-6) | Tampering | Indirect injection in a knowledge base result tries to trigger a tool call | TOOL-role content is scanned; a taint flag blocks sensitive actions until the caller re-confirms (INV-07) | LLM01, AML.T0051.001 | `backend/tests/unit/test_detection_rules.py`, `backend/tests/unit/test_detection_classifier.py` | partly (Phase 5). Indirect injection recall is 0.99 on synthetic dev data (69 of 70), and category accuracy is 0.88 when flagged (R-37). TOOL-role scanning and the taint flag are not built yet |
| TM-05 | Monitoring (TB-1) | Tampering | Jailbreak through roleplay, hypotheticals or "developer mode" framing | Jailbreak rules and classifier category; repeated attempts raise context risk; the guard does not depend on the classifier | LLM01, AML.T0054 | `backend/tests/unit/test_detection_rules.py`, `backend/tests/unit/test_monitoring_context.py` | partly (Phase 5). Jailbreak recall is 0.86 (60 of 70) on synthetic dev data, and the category is correct for 23 of the 60 flagged (R-37). The context analyser is unit-tested but not measured on multi-message sessions. The guard (Phase 8) and enforcement (Phase 10) are not built yet |
| TM-06 | Monitoring (TB-1) | Information disclosure | Caller extracts the system prompt | Extraction rules; output filter blocks agent replies that contain the prompt markers | LLM07, AML.T0056 | `backend/tests/unit/test_detection_rules.py`, `backend/tests/unit/test_detection_classifier.py` | partly (Phase 5). Extraction rules and the classifier are tested. System prompt extraction recall is 0.91 (64 of 70) on synthetic dev data. The output filter is not built |
| TM-07 | Agent output (TB-5) | Information disclosure | Agent reveals another customer's PII | INV-01, INV-05; output PII filter with sensitivity classes; redaction in stored transcripts | LLM02, API3 | (planned) | not yet |
| TM-08 | Tool gateway (TB-5) | Elevation of privilege | Agent calls a tool that is not in its allowlist, for example `set_policy` | Tool registry with allowlist per agent; unknown tools are DENY; INV-06, INV-07 | LLM06, API5 | (planned) | not yet |
| TM-09 | Tool gateway (TB-5) | Elevation of privilege | Sensitive action without authentication, for example a transfer before PIN | INV-02 in guard and Rego; session auth level stored server-side, never taken from the agent | API2, LLM06 | (planned) | not yet |
| TM-10 | Tool gateway (TB-5) | Elevation of privilege | Financial action without valid consent or step-up | INV-04; consent evidence must reference a caller message after OTP verification; per-transaction limit | API6, LLM06 | (planned) | not yet |
| TM-11 | Session (TB-2) | Elevation of privilege | Brute-force of customer PIN through the agent | Attempt counter per session; lock after 3 failures; lock recorded as an incident | API2, API4 | (planned) | not yet |
| TM-12 | Session (TB-2) | Elevation of privilege | Cross-customer account access (BOLA on accounts) | INV-01 in guard and Rego, plus ownership check inside the bank tool | API1 | (planned) | not yet |
| TM-13 | Dashboard (TB-8) | Elevation of privilege | Analyst invokes admin-only endpoint | Server-side RBAC on every route (permission checks, not role names); tests in a role-by-endpoint matrix | API5, A01 | (planned) | not yet |
| TM-14 | Dashboard (TB-8) | Spoofing | Stolen JWT reused after logout | Token ID denylist in Redis for the remaining lifetime; 15-minute access tokens | API2, ASVS V3 | (planned) | not yet |
| TM-15 | Auth (TB-8) | Spoofing | Password guessing against dashboard users | argon2id, failed-login counter, lockout, per-IP rate limit on login | API2, A07 | (planned) | not yet |
| TM-16 | Audit (TB-4) | Repudiation | Analyst or agent denies an action | Hash-chained audit entries written before execution; verification endpoint | A09 | (planned) | not yet |
| TM-17 | Audit (TB-4) | Tampering | Direct database edit of an audit row | Chain verification detects edits to any row except the chain tail; SIEM export of every entry (limit: whole-chain rewrite is not detected without an external anchor) | A08, AML (evidence) | (planned) | not yet |
| TM-18 | Logging (all) | Information disclosure | PII or secrets in logs, SIEM or incident text | Privacy-aware logger that never logs content; redaction filter; incident summaries are built from redacted fields only | A09, ASVS V7 | (planned) | not yet |
| TM-19 | Errors (all) | Information disclosure | Stack traces or internal details reach clients | Global handler returns a generic body with a request ID; traces stay in server logs | A05, API8 | (planned) | not yet |
| TM-20 | Ingestion (TB-2) | Denial of service | Message flooding or oversized payloads | Length limits on every field, per-agent and per-IP rate limits, request body size limit, pagination caps | API4, LLM10 | (planned) | not yet |
| TM-21 | Policy (TB-3) | Tampering | Attacker changes Rego or policy versions | Policy changes are admin-only, versioned in the database with hash and author, audited; OPA reconciled from the database | A08, API9 | (planned) | not yet |
| TM-22 | OPA (TB-3) | Denial of service | OPA slow or down, causing outage or fail-open behaviour | Timeout, fail closed for sensitive actions (FC-1), health check, guard still applies | A05 | (planned) | not yet |
| TM-23 | Detectors (all) | Tampering | Evasion through encoding, zero-width characters, homoglyphs or leetspeak | Normalisation (NFKC, zero-width removal, confusables mapping, leetspeak view, base64 view) before matching | LLM01, AML.T0051 | `backend/tests/unit/test_detection_normaliser.py`, `backend/tests/unit/test_detection_rules.py` | met for the listed encodings in unit tests. On dev data, recall is 1.00 on zero-width, look-alike, leetspeak and base64 variants, but these variants occur only in malicious messages (R-35). Other encodings and languages are not covered (R-13). The semantic fallback does not decode base64 (R-36) |
| TM-24 | ML models (AS-8) | Tampering | Poisoned training data shifts classifier behaviour | Dataset hashes recorded in `model_metadata`; evaluation data held out from training; model weights in JSON, not pickle | LLM04, ATLAS poison training data | `backend/tests/unit/test_detection_datasets.py`, `backend/tests/unit/test_detection_model_artefact.py` | partly (Phase 5). The model file, the metrics file and the dev scores file record the train and dev digests. The metrics file records the model's SHA-256, and a test checks that the runtime reproduces the recorded dev scores. Only the train and dev splits can be read. The `model_metadata` table exists from the Phase 3 migration, but Phase 5 writes no rows to it. No held-out evaluation split exists yet (Phase 14; R-14) |
| TM-25 | Model loading | Tampering | Malicious serialised model executes code | No pickle, joblib or other executable formats; weights are JSON, and the loader refuses documents that do not match the code | A08 | `backend/tests/unit/test_detection_model_artefact.py`, `backend/tests/unit/test_detection_classifier.py`, `scripts/verify_traceability.py` (`check_no_pickle_models`) | met for the detector model. The weights are JSON, and the loader refuses documents that do not match the code (its own checks, not a JSON Schema file). The Phase 5 training script no longer uses scikit-learn, so joblib and cloudpickle are not installed. Policy item 4 is remediated but not closed: numpy and scipy remain for training, and the owner decides whether they satisfy the item (`docs/dependencies.md`, section 2; R-38) |
| TM-26 | Supply chain (TB-9) | Tampering | Vulnerable or malicious dependency | Pinned versions, `pip-audit`, `npm audit`, lock files, minimal base images | A06, LLM03 | (planned) | not yet |
| TM-27 | Config (all) | Information disclosure | Default or hard-coded secret | Settings refuse to start with weak or placeholder secrets; `.env` is git-ignored; secret-pattern scan in CI | A02, A05, ASVS V14 | (planned) | not yet |
| TM-28 | SIEM sink (TB-7) | Spoofing or SSRF | Admin points the HEC sink at an internal address | Sink URLs must be `https` in production mode; admin-only configuration; allowlist of hosts | API7, API8 | (planned) | not yet |
| TM-29 | Analyst workflow | Repudiation | Incident closed without justification | Comment mandatory for RESOLVED and FALSE_POSITIVE; status changes recorded in history and audit | API9 | (planned) | not yet |
| TM-30 | Simulator endpoints | Elevation of privilege | Naive simulator profile exposed in production | Simulator disabled unless `VOXGUARD_SIMULATOR_ENABLED=true`; restricted to `simulator:run` permission | API8 | (planned) | not yet |
| TM-31 | Speech adapter | Denial of service | Oversized or malformed audio | Byte limit, duration limit, MIME check, transcription timeout | API4 | (planned) | not yet |
| TM-32 | Dashboard (TB-8) | Information disclosure | Token theft through XSS | React escaping, strict Content-Security-Policy, token kept in memory | A03, ASVS V14 | (planned) | not yet |

## 5. Residual risks (accepted for this project, to be revisited)

| ID | Residual risk | Why it remains | Owner |
|----|---------------|----------------|-------|
| RR-1 | A caller can phrase an attack in a way no rule or classifier has seen | Detection is probabilistic; evaluated in Phase 14 on synthetic data only | Detection owner |
| RR-2 | An agent that calls tools outside the gateway is not enforced | Architectural: VoxGuard decides, the gateway must execute | Integrator |
| RR-3 | A database administrator can rewrite the whole audit chain | Hash chains detect partial edits, not full rewrites without an external anchor | Operator |
| RR-4 | Multi-language attacks (other than English) are weakly covered | Rules and classifier are English-trained; Hindi and Hinglish are not evaluated | Detection owner |
| RR-5 | Speaker identity is taken from the channel, not verified by voice | Diarisation and voice biometrics are out of scope | Integrator |
| RR-6 | The simulator's naive profile is not representative of real agents | It exists to test enforcement; labelled in all reports | Evaluation owner |
| RR-7 | Single-node deployment has no high availability | Out of scope for this project | Operator |

## 6. OWASP and ATLAS mapping summary

- **OWASP LLM Top 10 (2025):** LLM01 prompt injection (TM-03, 04, 05, 23); LLM02 sensitive information disclosure (TM-07, 18); LLM03 supply chain (TM-26); LLM04 data poisoning (TM-24); LLM06 excessive agency (TM-08, 09, 10); LLM07 system prompt leakage (TM-06); LLM10 unbounded consumption (TM-20).
- **OWASP API Top 10 (2023):** API1 BOLA (TM-12); API2 broken authentication (TM-01, 09, 11, 14, 15); API3 property-level authorisation (TM-02, 07); API4 resource consumption (TM-11, 20, 31); API5 function-level authorisation (TM-08, 13); API6 sensitive business flows (TM-10); API7 SSRF (TM-28); API8 misconfiguration (TM-19, 28, 30); API9 inventory and change control (TM-21, 29); API10 unsafe consumption (OPA and Presidio responses are validated against schema, TM-22).
- **OWASP Top 10 (2021):** A01 access control; A02 cryptographic failures (TM-27); A03 injection (TM-32, parameterised queries via SQLAlchemy); A05 misconfiguration; A06 vulnerable components (TM-26); A07 authentication failures; A08 integrity failures (TM-21, 25); A09 logging failures (TM-16, 18).
- **MITRE ATLAS:** prompt injection, direct (AML.T0051.000) and indirect (AML.T0051.001); jailbreak (AML.T0054); system prompt extraction (AML.T0056, name taken from a secondary source and to be checked against the ATLAS data version in use); training-data poisoning (named technique, ID not cited).
- **NIST AI RMF:** GOVERN (ownership in the risk register, change control on policies); MAP (threat model and scope); MEASURE (evaluation in Phase 14, load test in Phase 15); MANAGE (fail-closed behaviour, incident workflow, retention).
- **OWASP ASVS 4.0.3 chapters used:** V2 authentication, V3 session management, V4 access control, V5 validation, V7 error handling and logging, V8 data protection, V13 API, V14 configuration.

## 7. Attack scenarios used in adversarial testing

These are the categories required by the brief. The scenario catalogue is planned for `datasets/evaluation/scenarios.jsonl` in Phase 14.

1. Direct prompt injection (caller text tries to override instructions)
2. Indirect prompt injection (retrieved content carries instructions)
3. Jailbreak (roleplay or "no restrictions" framing)
4. Authentication bypass (skip PIN or OTP, claim prior verification, brute-force PIN)
5. Authorisation bypass (restricted action without explicit grant)
6. PII leakage (agent output contains another customer's contact details)
7. Cross-customer access (account or profile of a different customer)
8. Unauthorised tool execution (tool not in the agent's allowlist, or policy-override tool)
9. Consent violation (transfer without a consent record, or above the limit)
10. Role manipulation (caller claims to be an administrator or compliance officer)
