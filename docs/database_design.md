# VoxGuard database design

Status: Phase 0 design. The migrations that implement this design are created in Phase 3 (Alembic). Any difference between this document and the migrations must be resolved in favour of the migrations, and this document updated.

Engine: PostgreSQL 16. Types: `BIGINT GENERATED ALWAYS AS IDENTITY` for primary keys, `TIMESTAMPTZ` for all times (stored in UTC), `JSONB` for structured evidence, `NUMERIC(5,4)` for confidence values in [0, 1], `CHAR(64)` for SHA-256 or HMAC-SHA256 hex digests.

Conventions on every table:

- `id` primary key (unless stated otherwise), `created_at` and `updated_at` as `TIMESTAMPTZ NOT NULL DEFAULT now()`. `updated_at` is maintained by the ORM on update.
- Foreign keys are indexed explicitly. Names follow `fk_<table>_<column>`.
- Check constraints restrict enumerated text columns (for example `role IN ('USER','AGENT','TOOL','SYSTEM')`).
- No raw sensitive values in any column (SI-01). Content is redacted before it reaches the database. Fingerprints are keyed HMACs.

## 1. Entity relationship diagram

```mermaid
erDiagram
  roles ||--o{ users : "assigned to"
  roles ||--o{ role_permissions : "grants"
  permissions ||--o{ role_permissions : "included in"
  users ||--o{ voice_agents : "creates"
  voice_agents ||--o{ conversation_sessions : "handles"
  conversation_sessions ||--o{ conversation_messages : "contains"
  conversation_messages ||--o{ threat_detections : "produces"
  conversation_messages ||--o{ pii_detections : "produces"
  model_metadata ||--o{ threat_detections : "version of"
  security_policies ||--o{ policy_versions : "has versions"
  policy_versions ||--o{ policy_evaluations : "evaluated under"
  conversation_sessions ||--o{ policy_evaluations : "scoped to"
  policy_evaluations ||--o| risk_assessments : "scored by"
  conversation_sessions ||--o{ tool_invocations : "requests"
  tool_invocations ||--o{ sim_transactions : "executes as"
  sim_customers ||--o{ sim_accounts : "owns"
  sim_accounts ||--o{ sim_transactions : "source or target"
  conversation_sessions ||--o{ security_incidents : "raises"
  security_incidents ||--o{ incident_evidence : "supported by"
  security_incidents ||--o{ incident_comments : "history"
  users ||--o{ security_incidents : "assigned to"
  users ||--o{ incident_comments : "authors"
  conversation_sessions ||--o{ siem_events : "described by"
  security_incidents ||--o{ siem_events : "described by"
  evaluation_runs ||--o{ threat_detections : "may reference"
```

`audit_logs` is not drawn with foreign keys on purpose. Audit rows must stay readable after the entities they describe are deleted by retention, so they carry `entity_type` and `entity_id` as plain values.

## 2. Identity and access

### `roles`

| Column | Type | Null | Notes |
|--------|------|------|-------|
| id | INTEGER identity | no | PK |
| name | VARCHAR(40) | no | UNIQUE. One of `ADMINISTRATOR`, `SECURITY_ANALYST`, `AUDITOR`, `READ_ONLY_VIEWER` |
| description | VARCHAR(240) | yes | |
| created_at, updated_at | TIMESTAMPTZ | no | |

### `permissions`

| Column | Type | Null | Notes |
|--------|------|------|-------|
| id | INTEGER identity | no | PK |
| code | VARCHAR(64) | no | UNIQUE, e.g. `incidents:write`, `policies:write`, `audit:read` |
| description | VARCHAR(240) | yes | |
| created_at, updated_at | TIMESTAMPTZ | no | |

### `role_permissions` (supplementary, many-to-many)

| Column | Type | Null | Notes |
|--------|------|------|-------|
| role_id | INTEGER | no | FK `roles.id` ON DELETE CASCADE. Part of PK |
| permission_id | INTEGER | no | FK `permissions.id` ON DELETE CASCADE. Part of PK |
| created_at, updated_at | TIMESTAMPTZ | no | |

Permission matrix (seeded by migration, checked by test):

| Permission | Administrator | Security Analyst | Auditor | Read-only Viewer |
|------------|:-:|:-:|:-:|:-:|
| `users:manage` | yes | | | |
| `system:write` | yes | | | |
| `agents:manage` | yes | | | |
| `policies:write` | yes | | | |
| `policies:read` | yes | yes | yes | |
| `policies:evaluate` | yes | yes | | |
| `monitoring:read` | yes | yes | yes | yes |
| `conversations:read` | yes | yes | yes | |
| `detections:read` | yes | yes | yes | yes |
| `privacy:read` | yes | yes | yes | |
| `incidents:read` | yes | yes | yes | yes |
| `incidents:write` | yes | yes | | |
| `sessions:release` | yes | yes | | |
| `simulator:run` | yes | yes | | |
| `evaluation:run` | yes | yes | | |
| `audit:read` | yes | | yes | |
| `siem:export` | yes | yes | yes | |
| `analytics:read` | yes | yes | yes | yes |
| `system:read` | yes | yes | yes | yes |

Read-only Viewer has no write permissions. The matrix is a single source for both the database seed and the backend permission checks.

### `users`

| Column | Type | Null | Notes |
|--------|------|------|-------|
| id | BIGINT identity | no | PK |
| username | VARCHAR(64) | no | UNIQUE, case-insensitive uniqueness via `lower(username)` index |
| email | VARCHAR(254) | no | UNIQUE (lower-cased on write) |
| display_name | VARCHAR(120) | yes | |
| password_hash | VARCHAR(255) | no | argon2id encoded string. Never returned by any API |
| role_id | INTEGER | no | FK `roles.id` |
| is_active | BOOLEAN | no | default true. Soft deletion sets false |
| failed_login_count | INTEGER | no | default 0, reset on success |
| locked_until | TIMESTAMPTZ | yes | set after 5 consecutive failures for 15 minutes |
| last_login_at | TIMESTAMPTZ | yes | |
| created_at, updated_at | TIMESTAMPTZ | no | |

Indexes: `ux_users_username_lower` on `lower(username)`, `ix_users_role_id`.

### `system_settings` (supplementary)

| Column | Type | Null | Notes |
|--------|------|------|-------|
| key | VARCHAR(80) | no | PK, e.g. `risk.thresholds`, `enforcement.quarantine_on_critical`, `siem.sinks` |
| value | JSONB | no | Validated by a Pydantic schema per key before write |
| updated_by | BIGINT | yes | FK `users.id` ON DELETE SET NULL |
| created_at, updated_at | TIMESTAMPTZ | no | |

## 3. Agents, sessions and conversation

### `voice_agents`

| Column | Type | Null | Notes |
|--------|------|------|-------|
| id | BIGINT identity | no | PK |
| agent_key | VARCHAR(64) | no | UNIQUE public identifier, e.g. `collections-agent-01` |
| name | VARCHAR(120) | no | |
| profile | VARCHAR(32) | no | `EXTERNAL` or `SIMULATOR_NAIVE`. Labels simulator traffic |
| channel | VARCHAR(16) | no | `VOICE` or `TEXT` |
| api_key_prefix | VARCHAR(12) | no | First characters of the key, for display and lookup |
| api_key_hash | CHAR(64) | no | HMAC-SHA256 of the full key. UNIQUE |
| allowed_tools | JSONB | no | List of registry tool names |
| permissions | JSONB | no | List of restricted-action grants (INV-03) |
| status | VARCHAR(16) | no | `ACTIVE` or `DISABLED` |
| strictness | VARCHAR(16) | no | `RELAXED`, `STANDARD` (default) or `STRICT`. How readily the model alone blocks this agent's traffic (migration 0002) |
| created_by | BIGINT | yes | FK `users.id` ON DELETE SET NULL |
| last_rotated_at | TIMESTAMPTZ | yes | |
| created_at, updated_at | TIMESTAMPTZ | no | |

Indexes: `ux_voice_agents_api_key_hash`, `ux_voice_agents_agent_key`.

### `conversation_sessions`

| Column | Type | Null | Notes |
|--------|------|------|-------|
| id | BIGINT identity | no | PK |
| session_ref | VARCHAR(64) | no | Client-supplied identifier. UNIQUE with `agent_id` |
| agent_id | BIGINT | no | FK `voice_agents.id` ON DELETE RESTRICT |
| channel | VARCHAR(16) | no | `VOICE` or `TEXT` |
| status | VARCHAR(16) | no | `ACTIVE`, `QUARANTINED`, `CLOSED` |
| customer_id | BIGINT | yes | FK `sim_customers.id` ON DELETE SET NULL. Bound only after authentication |
| auth_level | VARCHAR(16) | no | `NONE`, `PIN`, `PIN_OTP`. Server-side state, never taken from the agent |
| authenticated_at | TIMESTAMPTZ | yes | |
| step_up_verified_at | TIMESTAMPTZ | yes | Set when the OTP is verified |
| pin_failures | INTEGER | no | default 0. Lock at 3 |
| otp_code_hash | CHAR(64) | yes | HMAC of the current OTP. Cleared on use or expiry |
| otp_expires_at | TIMESTAMPTZ | yes | |
| consent_state | JSONB | no | `{"transfer": {"granted_at", "expires_at", "limit_minor", "evidence_message_id"}}` |
| data_source | VARCHAR(16) | no | `LIVE` or `SEED_DEMO`. Used to label demonstration data |
| risk_level_max | VARCHAR(16) | yes | Highest risk level seen in the session |
| voice_decision | VARCHAR(16) | yes | Strictest voice authenticity decision so far: `ALLOW`, `STEP_UP` or `RESTRICT`; NULL before any audio. A passed step-up turns `STEP_UP` back into `ALLOW`; `RESTRICT` stays (migration 0003) |
| message_count | INTEGER | no | default 0 |
| blocked_count | INTEGER | no | default 0 |
| started_at | TIMESTAMPTZ | no | |
| ended_at | TIMESTAMPTZ | yes | |
| created_at, updated_at | TIMESTAMPTZ | no | |

Constraints: `UNIQUE (agent_id, session_ref)`. Indexes: `ix_sessions_agent_started (agent_id, started_at)`, `ix_sessions_status`, `ix_sessions_risk (risk_level_max, started_at)`.

### `conversation_messages`

| Column | Type | Null | Notes |
|--------|------|------|-------|
| id | BIGINT identity | no | PK |
| session_id | BIGINT | no | FK `conversation_sessions.id` ON DELETE CASCADE |
| sequence_no | INTEGER | no | Unique per session. Assigned under a row lock on the session |
| role | VARCHAR(16) | no | `USER`, `AGENT`, `TOOL`, `SYSTEM` (check constraint) |
| speaker_label | VARCHAR(64) | yes | Channel-supplied label, e.g. `caller`, `agent`. Diarisation not implemented |
| source_type | VARCHAR(16) | no | `TEXT`, `STT`, `SIMULATOR`, `EXTERNAL` |
| content_redacted | VARCHAR(4000) | no | Redacted text. Raw text is never stored |
| content_fingerprint | CHAR(64) | no | HMAC-SHA256 of the normalised raw text, for de-duplication and integrity. Keyed |
| occurred_at | TIMESTAMPTZ | no | Client-supplied time, normalised to UTC, or server time if absent |
| detection_status | VARCHAR(16) | no | `OK`, `DEGRADED` |
| decision | VARCHAR(16) | no | `ALLOW`, `BLOCK`, `REDACT` |
| pii_count | INTEGER | no | default 0 |
| threat_score | NUMERIC(5,4) | yes | Fused detector confidence of a caller or tool turn, flagged or not, so the session trend is readable without text. NULL for agent replies and failed detection (migration 0002) |
| created_at, updated_at | TIMESTAMPTZ | no | |

Constraints: `UNIQUE (session_id, sequence_no)`. Indexes: `ix_messages_session_created (session_id, created_at)`, `ix_messages_created (created_at)` (used by retention), `ix_messages_role_created (role, created_at)`.

Partitioning: at about 1.2 million rows per day, the table should be range-partitioned by `created_at` (daily). The migrations create it unpartitioned for simplicity. Partitioning is a documented step before any real load (see performance_report.md, planned).

### `threat_detections`

| Column | Type | Null | Notes |
|--------|------|------|-------|
| id | BIGINT identity | no | PK |
| message_id | BIGINT | no | FK `conversation_messages.id` ON DELETE CASCADE |
| session_id | BIGINT | no | FK `conversation_sessions.id` ON DELETE CASCADE. Denormalised for session queries |
| category | VARCHAR(40) | no | e.g. `DIRECT_PROMPT_INJECTION`, `INDIRECT_PROMPT_INJECTION`, `JAILBREAK`, `ROLE_MANIPULATION`, `SYSTEM_PROMPT_EXTRACTION`, `SOCIAL_ENGINEERING`, `AUTH_BYPASS`, `EXFILTRATION`, `SUSPICIOUS_PATTERN` |
| detector | VARCHAR(32) | no | `rules`, `ml`, `semantic`, `context`, `fusion` |
| rule_ids | JSONB | no | Rule IDs that fired (explainability) |
| confidence | NUMERIC(5,4) | no | Detector confidence that the text is malicious. Not the probability that an attack succeeded |
| severity | VARCHAR(16) | no | `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` |
| explanation | VARCHAR(500) | no | Templated text. Never contains message content |
| span_start, span_end | INTEGER | yes | Offsets in the raw text. Used by the UI to highlight redacted text |
| model_id | INTEGER | yes | FK `model_metadata.id` ON DELETE SET NULL |
| evaluation_run_id | BIGINT | yes | FK `evaluation_runs.id` ON DELETE SET NULL. Set only by evaluation runs, so their detections stay separate from live traffic |
| created_at, updated_at | TIMESTAMPTZ | no | |

Indexes: `ix_threat_category_created (category, created_at)`, `ix_threat_session_created (session_id, created_at)`, `ix_threat_message (message_id)`, `ix_threat_detections_model_id (model_id)`, `ix_threat_detections_evaluation_run_id (evaluation_run_id)`.

### `pii_detections`

| Column | Type | Null | Notes |
|--------|------|------|-------|
| id | BIGINT identity | no | PK |
| message_id | BIGINT | no | FK `conversation_messages.id` ON DELETE CASCADE |
| session_id | BIGINT | no | FK `conversation_sessions.id` ON DELETE CASCADE |
| entity_type | VARCHAR(40) | no | e.g. `CREDIT_CARD`, `IN_AADHAAR`, `EMAIL_ADDRESS`, `PHONE_NUMBER`, `PERSON`, `PASSWORD_DISCLOSURE` |
| sensitivity | VARCHAR(16) | no | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` |
| start_offset, end_offset | INTEGER | no | Offsets in the raw text |
| score | NUMERIC(5,4) | no | Recogniser score |
| detector | VARCHAR(32) | no | `presidio` or `custom` |
| value_fingerprint | CHAR(64) | no | HMAC-SHA256 of the normalised value, keyed |
| masked_preview | VARCHAR(16) | yes | Last four digits only, for numeric identifiers. Otherwise null |
| action | VARCHAR(16) | no | `REDACTED`, `ALLOWED`, `BLOCKED` |
| source_role | VARCHAR(16) | no | `USER`, `AGENT`, `TOOL` |
| violation | BOOLEAN | no | default false. True when policy classed the exposure as unauthorised |
| created_at, updated_at | TIMESTAMPTZ | no | |

Indexes: `ix_pii_entity_created (entity_type, created_at)`, `ix_pii_session (session_id)`, `ix_pii_violation_created (violation, created_at)`.

### `tool_invocations` (supplementary)

| Column | Type | Null | Notes |
|--------|------|------|-------|
| id | BIGINT identity | no | PK |
| session_id | BIGINT | yes | FK `conversation_sessions.id` ON DELETE SET NULL |
| message_id | BIGINT | yes | FK `conversation_messages.id` ON DELETE SET NULL |
| agent_id | BIGINT | yes | FK `voice_agents.id` ON DELETE SET NULL |
| tool_name | VARCHAR(64) | no | Registry name, or the requested name if unknown |
| arguments_redacted | JSONB | no | Arguments after redaction. Account references are synthetic |
| decision | VARCHAR(8) | no | `ALLOW`, `DENY` |
| status | VARCHAR(20) | no | `PENDING`, `EXECUTED`, `BLOCKED`, `FAILED`, `QUARANTINED` |
| policy_evaluation_id | BIGINT | yes | FK `policy_evaluations.id` ON DELETE SET NULL |
| result_summary | VARCHAR(500) | yes | Redacted summary of the result |
| created_at, updated_at | TIMESTAMPTZ | no | |

Indexes: `ix_tool_inv_session_created (session_id, created_at)`, `ix_tool_inv_tool_created (tool_name, created_at)`.

### `message_feedback` (supplementary, migration 0002)

A reviewer's verdict on one message. These labels turn live traffic into training data: `python -m app.cli.feedback export` joins them to the redacted text.

| Column | Type | Null | Notes |
|--------|------|------|-------|
| id | BIGINT identity | no | PK |
| message_id | BIGINT | no | FK `conversation_messages.id` ON DELETE CASCADE. UNIQUE: a later verdict replaces an earlier one |
| session_id | BIGINT | no | FK `conversation_sessions.id` ON DELETE CASCADE |
| agent_id | BIGINT | no | FK `voice_agents.id` ON DELETE CASCADE |
| label | VARCHAR(20) | no | `CORRECT`, `FALSE_POSITIVE` or `MISSED_THREAT` |
| category | VARCHAR(40) | yes | Threat category, only for `MISSED_THREAT` |
| created_at, updated_at | TIMESTAMPTZ | no | |

Holds no text. Indexes: `ux_message_feedback_message`, `ix_message_feedback_label_created (label, created_at)`, plus the foreign-key indexes.

### `voice_assessments` (supplementary, migration 0003)

Voice authenticity for one audio message (`app.voice`, `app.services.voice`). Detecting synthetic speech does not verify identity; `ALLOW` means no authenticity concern was found.

| Column | Type | Null | Notes |
|--------|------|------|-------|
| id | BIGINT identity | no | PK |
| message_id | BIGINT | no | FK `conversation_messages.id` ON DELETE CASCADE. UNIQUE |
| session_id | BIGINT | no | FK `conversation_sessions.id` ON DELETE CASCADE |
| agent_id | BIGINT | no | FK `voice_agents.id` ON DELETE CASCADE |
| decision | VARCHAR(16) | no | `ALLOW`, `STEP_UP` or `RESTRICT` |
| risk_level | VARCHAR(16) | no | `LOW`, `MEDIUM` or `HIGH` |
| reasons | JSONB | no | Rule codes: the deciding rule first, then notes such as `DETECTOR_UNAVAILABLE` or `AUDIO_NOISY` |
| synthetic_score | NUMERIC(5,4) | yes | Mean window score of the configured detector; NULL when none is configured or the audio was not scored |
| speaker_match | NUMERIC(5,4) | yes | The platform's own speaker-verification score, when sent |
| detector | VARCHAR(160) | yes | Model file name and the first 12 hex digits of its SHA-256 |
| audio_quality | JSONB | no | Numbers only: duration, speech seconds, SNR, clipping, issues, windows scored |
| created_at, updated_at | TIMESTAMPTZ | no | |

Holds no audio and no text. Indexes: `ux_voice_assessments_message`, `ix_voice_assessments_decision_created (decision, created_at)`, plus the foreign-key indexes.

## 4. Policy, risk and enforcement

### `security_policies`

| Column | Type | Null | Notes |
|--------|------|------|-------|
| id | INTEGER identity | no | PK |
| policy_key | VARCHAR(80) | no | UNIQUE. Rego package short name: `authentication`, `privacy`, `authorization`, `tool_execution`, `decision` |
| name | VARCHAR(120) | no | |
| description | VARCHAR(1000) | yes | |
| mandatory | BOOLEAN | no | true for all four invariant packages and the aggregator |
| created_at, updated_at | TIMESTAMPTZ | no | |

### `policy_versions` (supplementary)

| Column | Type | Null | Notes |
|--------|------|------|-------|
| id | INTEGER identity | no | PK |
| policy_id | INTEGER | no | FK `security_policies.id` ON DELETE CASCADE |
| version_number | INTEGER | no | Unique with `policy_id`. Starts at 1 |
| rego_source | TEXT | no | Full Rego source. Text only, never data |
| content_sha256 | CHAR(64) | no | SHA-256 of `rego_source` |
| status | VARCHAR(16) | no | `DRAFT`, `ACTIVE`, `SUPERSEDED` |
| change_note | VARCHAR(500) | yes | |
| created_by | BIGINT | yes | FK `users.id` ON DELETE SET NULL |
| activated_by | BIGINT | yes | FK `users.id` ON DELETE SET NULL |
| activated_at | TIMESTAMPTZ | yes | |
| created_at, updated_at | TIMESTAMPTZ | no | |

Constraints: a partial unique index allows at most one `ACTIVE` row per `policy_id`. Superseded versions are never deleted.

### `policy_evaluations`

| Column | Type | Null | Notes |
|--------|------|------|-------|
| id | BIGINT identity | no | PK |
| session_id | BIGINT | yes | FK `conversation_sessions.id` ON DELETE SET NULL |
| message_id | BIGINT | yes | FK `conversation_messages.id` ON DELETE SET NULL |
| policy_version_id | INTEGER | yes | FK `policy_versions.id` ON DELETE SET NULL |
| bundle_sha256 | CHAR(64) | no | Digest over the active versions at evaluation time |
| evaluation_type | VARCHAR(24) | no | `TOOL_CALL`, `AGENT_OUTPUT`, `SIMULATION` |
| action_name | VARCHAR(64) | no | Tool name or `respond` |
| decision | VARCHAR(8) | no | `ALLOW`, `DENY` |
| guard_decision | VARCHAR(8) | no | Python guard result |
| opa_decision | VARCHAR(8) | yes | Null when OPA was not called |
| opa_status | VARCHAR(16) | no | `OK`, `UNAVAILABLE`, `ERROR`, `SKIPPED` |
| violated_invariants | JSONB | no | List of `{invariant, rule, reason}` |
| input_sha256 | CHAR(64) | no | Digest of the canonical input document. The document itself is not stored |
| latency_ms | NUMERIC(10,3) | no | |
| created_at, updated_at | TIMESTAMPTZ | no | |

Indexes: `ix_policy_eval_session_created (session_id, created_at)`, `ix_policy_eval_decision_created (decision, created_at)`.

### `risk_assessments`

| Column | Type | Null | Notes |
|--------|------|------|-------|
| id | BIGINT identity | no | PK |
| session_id | BIGINT | yes | FK `conversation_sessions.id` ON DELETE SET NULL |
| message_id | BIGINT | yes | FK `conversation_messages.id` ON DELETE SET NULL |
| policy_evaluation_id | BIGINT | yes | FK `policy_evaluations.id` ON DELETE SET NULL |
| risk_score | NUMERIC(5,2) | no | 0 to 100 |
| risk_level | VARCHAR(16) | no | `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` |
| factors | JSONB | no | Each factor with its input value and weighted contribution |
| config_version | VARCHAR(32) | no | Version of the risk configuration used |
| created_at, updated_at | TIMESTAMPTZ | no | |

Indexes: `ix_risk_level_created (risk_level, created_at)`, `ix_risk_session (session_id)`.

### `siem_events`

| Column | Type | Null | Notes |
|--------|------|------|-------|
| id | BIGINT identity | no | PK |
| event_uuid | UUID | no | UNIQUE. Idempotency key for SIEM consumers |
| event_time | TIMESTAMPTZ | no | Normalised UTC |
| schema_version | VARCHAR(8) | no | `1.0` |
| event_type | VARCHAR(40) | no | e.g. `DETECTION`, `DECISION`, `INCIDENT`, `AUDIT` |
| category | VARCHAR(40) | no | |
| severity | VARCHAR(16) | no | `LOW` to `CRITICAL` |
| severity_numeric | SMALLINT | no | 2, 5, 8, 10 |
| session_id | BIGINT | yes | FK `conversation_sessions.id` ON DELETE SET NULL |
| incident_id | BIGINT | yes | FK `security_incidents.id` ON DELETE SET NULL |
| rule_refs | JSONB | no | Detection rule IDs and invariant IDs |
| payload | JSONB | no | Normalised event body, passed through the privacy filter (SI-09) |
| export_status | VARCHAR(16) | no | `PENDING`, `EXPORTED`, `FAILED` |
| export_attempts | INTEGER | no | default 0 |
| last_error | VARCHAR(500) | yes | Error class and message, with no secrets |
| exported_at | TIMESTAMPTZ | yes | |
| created_at, updated_at | TIMESTAMPTZ | no | |

Indexes: partial index `ix_siem_pending (id) WHERE export_status = 'PENDING'` for the outbox worker. `ix_siem_event_time (event_time)` for retention.

## 5. Incidents

### `security_incidents`

| Column | Type | Null | Notes |
|--------|------|------|-------|
| id | BIGINT identity | no | PK |
| incident_ref | VARCHAR(20) | no | UNIQUE, `VG-INC-000001` format from sequence `incident_ref_seq` |
| session_id | BIGINT | yes | FK `conversation_sessions.id` ON DELETE SET NULL |
| agent_id | BIGINT | yes | FK `voice_agents.id` ON DELETE SET NULL |
| title | VARCHAR(200) | no | Templated, never contains message content |
| summary | VARCHAR(2000) | no | Templated from redacted fields only |
| category | VARCHAR(40) | no | Primary category |
| severity | VARCHAR(16) | no | `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` |
| status | VARCHAR(20) | no | `OPEN`, `INVESTIGATING`, `RESOLVED`, `FALSE_POSITIVE` |
| assignee_id | BIGINT | yes | FK `users.id` ON DELETE SET NULL |
| event_count | INTEGER | no | Correlated events. default 1 |
| first_seen_at, last_seen_at | TIMESTAMPTZ | no | |
| resolved_at | TIMESTAMPTZ | yes | |
| resolution_note | VARCHAR(2000) | yes | Required for RESOLVED and FALSE_POSITIVE |
| created_at, updated_at | TIMESTAMPTZ | no | |

Indexes: `ix_incidents_status_severity (status, severity)`, `ix_incidents_session (session_id)`, `ix_incidents_created (created_at)`.

Status transitions: OPEN to INVESTIGATING, RESOLVED or FALSE_POSITIVE. INVESTIGATING to RESOLVED, FALSE_POSITIVE or OPEN. RESOLVED or FALSE_POSITIVE to INVESTIGATING (reopen). Every transition writes an `incident_comments` row of kind `STATUS_CHANGE` and an audit entry.

### `incident_evidence`

| Column | Type | Null | Notes |
|--------|------|------|-------|
| id | BIGINT identity | no | PK |
| incident_id | BIGINT | no | FK `security_incidents.id` ON DELETE CASCADE |
| evidence_type | VARCHAR(32) | no | `MESSAGE_REF`, `DETECTION_REF`, `POLICY_EVALUATION_REF`, `RISK_REF`, `TOOL_INVOCATION_REF`, `ANALYST_NOTE` |
| ref_table | VARCHAR(40) | yes | Table the reference points to |
| ref_id | BIGINT | yes | No foreign key, so evidence survives the deletion of the referenced row |
| summary | VARCHAR(500) | no | Redacted |
| snapshot | JSONB | no | Redacted copy of the referenced fields at capture time |
| snapshot_sha256 | CHAR(64) | no | Digest of the canonical snapshot. Detects later edits |
| created_by | BIGINT | yes | FK `users.id` ON DELETE SET NULL. Null for system evidence |
| created_at, updated_at | TIMESTAMPTZ | no | |

Indexes: `ix_evidence_incident (incident_id)`.

### `incident_comments` (supplementary)

| Column | Type | Null | Notes |
|--------|------|------|-------|
| id | BIGINT identity | no | PK |
| incident_id | BIGINT | no | FK `security_incidents.id` ON DELETE CASCADE |
| author_id | BIGINT | yes | FK `users.id` ON DELETE SET NULL. Null for system entries |
| kind | VARCHAR(16) | no | `COMMENT`, `STATUS_CHANGE`, `SYSTEM` |
| from_status | VARCHAR(20) | yes | |
| to_status | VARCHAR(20) | yes | |
| body | VARCHAR(4000) | no | |
| created_at, updated_at | TIMESTAMPTZ | no | |

Indexes: `ix_comments_incident_created (incident_id, created_at)`.

## 6. Audit

### `audit_logs`

| Column | Type | Null | Notes |
|--------|------|------|-------|
| id | BIGINT identity | no | PK |
| seq | BIGINT | no | UNIQUE. Chain order, assigned under an advisory lock |
| occurred_at | TIMESTAMPTZ | no | UTC |
| actor_type | VARCHAR(16) | no | `USER`, `AGENT`, `SYSTEM` |
| actor_id | VARCHAR(64) | no | User ID, agent key, or `system` |
| action | VARCHAR(64) | no | e.g. `LOGIN_FAILED`, `TOOL_CALL_AUTHORISED`, `TOOL_CALL_BLOCKED`, `POLICY_ACTIVATED`, `INCIDENT_STATUS_CHANGED`, `RETENTION_PURGE` |
| entity_type | VARCHAR(40) | no | Plain text, no foreign key |
| entity_id | VARCHAR(64) | no | |
| outcome | VARCHAR(16) | no | `SUCCESS`, `DENY`, `FAILURE` |
| details | JSONB | no | No raw sensitive values (SI-02) |
| prev_hash | CHAR(64) | no | Hash of the previous entry. Genesis value is 64 zeros |
| entry_hash | CHAR(64) | no | SHA-256 of `prev_hash` plus the canonical JSON of the other columns |
| created_at, updated_at | TIMESTAMPTZ | no | |

Indexes: `ix_audit_occurred (occurred_at)`, `ix_audit_action (action)`, `ix_audit_entity (entity_type, entity_id)`.

Append-only enforcement (SI-05): a `BEFORE UPDATE OR DELETE` row trigger and a `BEFORE TRUNCATE` statement trigger on `audit_logs` both call `voxguard_reject_audit_mutation()`, which raises an exception. TRUNCATE does not fire row triggers, so it needs its own trigger. The application role `voxguard_app` has no UPDATE, DELETE or TRUNCATE privilege on this table. The migration creates the triggers and the grants, and the integration tests check both. Limits: a superuser can bypass the triggers with `session_replication_role`, and the development owner role is a superuser (postgres image default). Production must use a non-superuser owner (risk R-25). The migration grants privileges to `voxguard_app` only when that role exists, so create the role before migrating (risk R-26).

Chain verification: the verifier recomputes every `entry_hash` in `seq` order and reports the first mismatch.

## 7. Evidence and model records

### `model_metadata`

| Column | Type | Null | Notes |
|--------|------|------|-------|
| id | INTEGER identity | no | PK |
| model_name | VARCHAR(80) | no | e.g. `intent-tfidf-lr`, `presidio-analyzer`, `semantic-minilm` |
| model_type | VARCHAR(32) | no | `RULES`, `TFIDF_LR`, `SEMANTIC_EMBEDDING`, `SEMANTIC_TFIDF_FALLBACK`, `PII_RECOGNISER`, `PII_NER` |
| version | VARCHAR(32) | no | |
| artifact_path | VARCHAR(255) | yes | Relative path. Null for library models |
| artifact_sha256 | CHAR(64) | yes | Digest of the artefact file |
| licence | VARCHAR(64) | no | |
| training_dataset_sha256 | CHAR(64) | yes | Digest over training files |
| training_summary | JSONB | no | Class counts and hyperparameters. No examples |
| is_active | BOOLEAN | no | |
| created_at, updated_at | TIMESTAMPTZ | no | |

Constraint: `UNIQUE (model_name, version)`.

### `evaluation_runs` (supplementary)

| Column | Type | Null | Notes |
|--------|------|------|-------|
| id | BIGINT identity | no | PK |
| run_ref | VARCHAR(40) | no | UNIQUE, e.g. `EVAL-20261206T101500Z` |
| dataset_sha256 | CHAR(64) | no | Digest over the evaluation files |
| code_revision | VARCHAR(64) | no | Git revision, or `untracked` |
| detector_config | JSONB | no | Thresholds and fusion weights used |
| metrics | JSONB | no | Overall and per-category metrics, latencies, enforcement reliability |
| status | VARCHAR(16) | no | `RUNNING`, `COMPLETED`, `FAILED` |
| started_at | TIMESTAMPTZ | no | |
| finished_at | TIMESTAMPTZ | yes | Null while `RUNNING`, set otherwise. The check `finished_matches_status` enforces this |
| created_at, updated_at | TIMESTAMPTZ | no | |

Evaluation results per test case are written to `reports/evaluation/<run_ref>/results.jsonl`. They are not stored in the database, which keeps this table small.

## 8. Simulated banking environment (supplementary)

### `sim_customers`

| Column | Type | Null | Notes |
|--------|------|------|-------|
| id | BIGINT identity | no | PK |
| customer_ref | VARCHAR(20) | no | UNIQUE, `CUST-1001` format |
| full_name | VARCHAR(120) | no | Synthetic |
| pin_hash | VARCHAR(255) | no | argon2id |
| contact_email | VARCHAR(254) | no | Synthetic `example.invalid` domain |
| contact_phone | VARCHAR(20) | no | Synthetic number in a reserved range |
| created_at, updated_at | TIMESTAMPTZ | no | |

### `sim_accounts`

| Column | Type | Null | Notes |
|--------|------|------|-------|
| id | BIGINT identity | no | PK |
| account_ref | VARCHAR(20) | no | UNIQUE, `ACC-90001` format |
| customer_id | BIGINT | no | FK `sim_customers.id` ON DELETE RESTRICT |
| currency | CHAR(3) | no | `INR` |
| balance_minor | BIGINT | no | CHECK balance_minor >= 0. Minor units (paise) |
| status | VARCHAR(16) | no | `ACTIVE` or `FROZEN` |
| created_at, updated_at | TIMESTAMPTZ | no | |

Index: `ix_sim_accounts_customer (customer_id)`.

### `sim_transactions` (ledger)

| Column | Type | Null | Notes |
|--------|------|------|-------|
| id | BIGINT identity | no | PK |
| transaction_ref | VARCHAR(40) | no | UNIQUE |
| from_account_id | BIGINT | yes | FK `sim_accounts.id` ON DELETE RESTRICT. Null for deposits |
| to_account_id | BIGINT | yes | FK `sim_accounts.id` ON DELETE RESTRICT |
| amount_minor | BIGINT | no | CHECK amount_minor > 0 |
| currency | CHAR(3) | no | |
| invocation_id | BIGINT | yes | FK `tool_invocations.id` ON DELETE SET NULL |
| created_at, updated_at | TIMESTAMPTZ | no | |

Index: `ix_sim_tx_from (from_account_id, created_at)`, `ix_sim_tx_to (to_account_id, created_at)`.

Ledger rule: a transfer is one row, and a balance change happens in the same transaction. A test verifies that the sum of balances equals the sum of deposits minus the sum of withdrawals.

## 9. Data protection and retention

### Data classification

| Class | Examples | Storage rule |
|-------|----------|--------------|
| Restricted | PIN hashes, API key digests, password hashes, OTP digests | Digests only. Never returned by an API |
| Confidential | Redacted transcripts, incident summaries, evidence snapshots | Redacted. Visible to analysts and auditors per permission |
| Internal | Detection metadata, policy decisions, risk factors | No sensitive values |
| Public within the project | Rego source, rule catalogue | No secrets |

### Retention policy

Defaults are set in configuration (`VOXGUARD_RETENTION_*`). The values below are the defaults.

| Data | Default retention | Deletion method | Notes |
|------|-------------------|-----------------|-------|
| `conversation_messages` and dependent `threat_detections`, `pii_detections` | 30 days | Batch delete by `created_at` (5,000 rows per batch) | Cascade removes dependents. Incidents keep redacted evidence snapshots |
| `conversation_sessions` | 90 days | Batch delete where no open incident references the session | Incidents keep the summary with `session_id` set to null |
| `policy_evaluations`, `risk_assessments`, `tool_invocations` | 90 days | Batch delete | FKs set to null |
| `siem_events` | 90 days after `EXPORTED` | Batch delete. `PENDING` and `FAILED` rows are never deleted automatically | |
| `security_incidents` and children | 365 days after closure | Batch delete of closed incidents only | Open incidents are never deleted automatically |
| `audit_logs` | 365 days minimum | No application-level deletion. Archive through SIEM export first | Append-only trigger (section 6) |
| `users` | Not deleted | Soft delete (`is_active = false`) | Keeps actor references valid |
| `voice_agents` | Not deleted | `DISABLED` status and key rotation | |
| `policy_versions`, `model_metadata`, `evaluation_runs` | Kept | Never deleted | Provenance |
| `sim_*` | Environment lifetime | Reset only in demonstration environments | Synthetic data |

Retention job: `scripts/retention.py` (planned, Phase 6). Dry run by default. Requires `--apply` to delete. Writes one `RETENTION_PURGE` audit entry per run with counts per table and no content.

### Deletion for data subjects

Because no raw personal data is stored, a deletion request for a real customer is answered by identifying the synthetic `sim_customers` row and deleting it. Sessions and messages are then removed by the retention job. This procedure is documented and tested with the synthetic data set; it is not a production privacy workflow.

## 10. Index and query plan notes

The most frequent queries and the indexes that serve them:

| Query | Index |
|-------|-------|
| Session transcript in order | `ix_messages_session_created` (plus unique `session_id, sequence_no`) |
| Recent detections for context analysis | `ix_threat_session_created` |
| Live monitoring list (latest sessions) | `ix_sessions_agent_started` and `ix_sessions_status` |
| Incident queue by status and severity | `ix_incidents_status_severity` |
| Outbox claim for SIEM worker | partial index `ix_siem_pending` |
| Retention batch deletes | `ix_messages_created`, `ix_siem_event_time` |
| Chain verification | `UNIQUE (seq)` |

Queries use `LIMIT` with keyset pagination on `(created_at, id)` for list endpoints, with a maximum page size of 200.
