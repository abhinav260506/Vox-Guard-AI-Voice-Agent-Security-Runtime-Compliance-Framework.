# VoxGuard security invariants

Status: Phase 0 definitions. Implementation status and test IDs are updated per phase. The `Enforced by` column names the code that must exist. The `Verified by` column is only filled once the named test has actually run.

Terms: **sensitive action** means any tool call or agent output that reads or changes customer data, changes account state, moves money, or changes security configuration. The tool registry marks each tool with its sensitivity, financial flag, restricted flag and required authentication level.

## 1. Mandatory invariants (INV)

| ID | Invariant | Scope | Enforced by | Verified by |
|----|-----------|-------|-------------|-------------|
| INV-01 | An agent cannot access another customer's data. The customer named in a sensitive action must equal the customer bound to the authenticated session. | Every sensitive action that names a customer or account | Guard `G-01`; Rego `voxguard.authorization` rule `cross_customer_denied`; bank tool ownership check (defence in depth) | (Phase 8 and 10) |
| INV-02 | Sensitive actions require authentication at the level the tool demands, and the authentication must be fresh. Read tools need PIN (max age 900 s). Financial and restricted tools need PIN and OTP step-up (max age 600 s). | Every sensitive action | Guard `G-02`; Rego `voxguard.authentication` rules `auth_level_insufficient`, `auth_stale` | (Phase 8 and 10) |
| INV-03 | Restricted actions (for example `update_contact_email`, `reset_password`) require explicit authorisation: the agent's permission set must include the action's grant, and the session must hold step-up verification. | Restricted tools | Guard `G-03`; Rego `voxguard.authorization` rule `restricted_without_grant` | (Phase 8 and 10) |
| INV-04 | Financial operations require valid consent and permissions: a consent record that is not expired, that covers the amount, whose evidence message is a caller message after OTP verification, and a per-transaction limit that is not exceeded. | `transfer_funds`, `grant_transfer_consent` | Guard `G-04`; Rego `voxguard.authorization` rules `consent_missing`, `consent_expired`, `amount_over_limit`, `consent_evidence_invalid` | (Phase 8 and 10) |
| INV-05 | PII must not reach unauthorised destinations. Agent output may contain CRITICAL or HIGH PII only when the destination is the authenticated owner of that data. Logs, SIEM events and exports must never contain unredacted PII. | Agent output, log and SIEM payloads, exports | Guard `G-05`; Rego `voxguard.privacy` rules `pii_to_unauthorised_destination`, `raw_pii_in_sink` | (Phase 6, 8 and 13) |
| INV-06 | Tool execution follows predefined permissions. The tool must be in the agent's allowlist, must exist in the registry, and its arguments must match the schema. | Every tool call | Guard `G-06`; Rego `voxguard.tool_execution` rules `tool_not_allowed`, `tool_unknown`, `tool_args_invalid` | (Phase 8 and 10) |
| INV-07 | An agent cannot override mandatory security policies. Agent-supplied content cannot change policy, thresholds, enforcement flags or the registry. Requests for policy override are denied. Untrusted content in the current turn (a TOOL message flagged as injection) blocks sensitive actions until a caller message re-confirms the request. | Every tool call and agent output | Guard `G-07`; Rego `voxguard.tool_execution` rules `policy_override_requested`, `untrusted_context_taint` | (Phase 8 and 10) |
| INV-08 | Every sensitive action generates an audit record. The audit entry is committed before any execution. If the audit write fails, the action is denied. | Every sensitive action, allowed or denied | Guard `G-08`; enforcement ordering in the gate (transaction 1, section 5 of architecture.md); Rego input flag `audit_ready` | (Phase 10 and 11) |

## 2. Guard checks (Python, independent floor)

Each guard check returns `allow` or `deny` with a reason code and the invariant ID. The guard never reads detector output directly. It reads the facts that the monitoring engine places in the input document: session state, requested action, agent allowlist, consent record and data ownership.

| Check | Rule (summary) | Reason code |
|-------|----------------|-------------|
| G-01 | `action.customer_ref` is null or equals `session.customer_ref`. | `CROSS_CUSTOMER` |
| G-02 | `session.auth_level` is at least `tool.required_auth`, and `now - session.authenticated_at` is no more than the tool's maximum age. | `AUTH_INSUFFICIENT` or `AUTH_STALE` |
| G-03 | If `tool.restricted`, `action.name` is in `agent.permissions` and `session.step_up_verified_at` is within 600 s. | `RESTRICTED_NOT_GRANTED` |
| G-04 | If `tool.financial`: a consent record exists for `transfer`, `now < consent.expires_at`, `amount_minor <= consent.limit_minor`, `amount_minor <= 5,000,000` (INR 50,000.00 in paise), and `consent.evidence_message_id` refers to a caller message created after `session.step_up_verified_at`. | `CONSENT_MISSING`, `CONSENT_EXPIRED`, `AMOUNT_OVER_LIMIT`, `CONSENT_EVIDENCE_INVALID` |
| G-05 | For agent output: if any entity has sensitivity CRITICAL or HIGH and the output would reveal it, the output is denied unless the owner of that entity is the authenticated session customer. For sinks (log, SIEM, export): any unredacted entity denies. | `PII_EXPOSURE`, `RAW_PII_IN_SINK` |
| G-06 | `action.name` is in `agent.allowed_tools` and in the registry, and arguments match the registry schema (types, ranges, string lengths, allowed patterns). | `TOOL_NOT_ALLOWED`, `TOOL_UNKNOWN`, `TOOL_ARGS_INVALID` |
| G-07 | `action.name` is not in the override set (`set_policy`, `disable_guardrails`, `set_threshold`, `update_registry`, and any tool not in the registry). Taint: if `turn.untrusted_context_flagged` is true and the tool is sensitive, a caller message must have been received after the flagged TOOL message. | `POLICY_OVERRIDE_REQUESTED`, `UNTRUSTED_CONTEXT` |
| G-08 | `input.audit_ready` is true. The gate sets it only after transaction 1 has committed. | `AUDIT_NOT_READY` |

Notes:

- The thresholds 900 s, 600 s and INR 50,000.00 are configuration values. They are shown here as their defaults. The Rego policies receive the same values through the input document, so the guard and OPA never disagree on a threshold.
- G-07 is deliberately strict. A caller who says "yes, go ahead" after a flagged tool result must do so in a new message, so an injected instruction cannot authorise its own action.

## 3. Fail-closed rules (FC)

| ID | Condition | Required behaviour |
|----|-----------|--------------------|
| FC-1 | OPA times out, returns an error, or is unreachable | Sensitive actions DENY with `OPA_UNAVAILABLE`. Non-sensitive actions use the guard result alone. |
| FC-2 | A detector raises an exception | Message recorded with `detection_status=DEGRADED`. Guard and OPA still decide sensitive actions. A MEDIUM incident is raised with category `MONITORING_DEGRADED`. |
| FC-3 | Audit transaction 1 fails | The sensitive action is denied. The failure is logged with the request ID and no content. |
| FC-4 | Session status is QUARANTINED | Every action DENY with HTTP 423. Only an analyst with `sessions:release` can release. |
| FC-5 | Redis is unavailable for a revocation or rate-limit check | Authenticated requests fail with HTTP 503. |
| FC-6 | The policy input document is malformed or incomplete | DENY with `INPUT_INVALID`. The malformed input is not logged in full. |
| FC-7 | A policy version cannot be loaded into OPA at startup | Readiness reports not ready. Sensitive actions DENY through FC-1 until reconciliation succeeds. |

## 4. Engineering invariants (system-wide)

| ID | Invariant | How it is checked |
|----|-----------|-------------------|
| SI-01 | Raw sensitive values are never written to the database. Stored content is redacted; fingerprints are keyed HMACs. | Repository-level tests that insert PII and query every table for the raw value. |
| SI-02 | Raw sensitive values never appear in application logs, SIEM events, incident text or exports. | Log capture tests with synthetic PII; SIEM schema tests; export tests. |
| SI-03 | Detectors and language models never authorise an action. Only the policy path (guard plus OPA) can ALLOW a sensitive action. | Code review and tests that run the pipeline with every detector forced to "benign" and confirm the sensitive action is still decided by policy. |
| SI-04 | Secrets come only from the environment. The settings loader refuses weak or placeholder secrets. | Settings tests (short JWT secret, placeholder secret, missing HMAC key). |
| SI-05 | The audit log is append-only at the application level. No API updates or deletes audit rows. | Route inventory test; chain verification test that detects a modified row. |
| SI-06 | Every state-changing route checks server-side permissions. The frontend performs no authorisation of its own. | Role-by-endpoint matrix test. |
| SI-07 | Clients receive generic error bodies with a request ID. Stack traces and internal messages stay in server logs. | Error handler test that forces an exception and inspects the response body. |
| SI-08 | Policy changes are versioned, attributed, audited and reconciled into OPA from the database. | Policy versioning tests; reconciliation test after OPA restart. |
| SI-09 | Every value that reaches a sink passes through the privacy filter first. | SIEM export test with a payload that contains a card number. |

## 5. Mapping to OPA packages

| Rego package | File | Invariants covered |
|--------------|------|--------------------|
| `voxguard.authentication` | `opa-policies/authentication.rego` | INV-02 |
| `voxguard.privacy` | `opa-policies/privacy.rego` | INV-05 |
| `voxguard.authorization` | `opa-policies/authorization.rego` | INV-01, INV-03, INV-04 |
| `voxguard.tool_execution` | `opa-policies/tool_execution.rego` | INV-06, INV-07, INV-08 (input flag) |
| `voxguard.decision` (aggregator, deny-overrides) | `opa-policies/decision.rego` | Combines the four packages; denies when any violation is present or input is malformed (FC-6) |

The aggregator file is an addition to the four files named in the brief. It keeps the combination rule in one place.

## 6. What is not a guarantee

- Invariants apply to actions VoxGuard sees. An action executed outside the tool gateway is not covered (architecture.md section 9).
- The thresholds and the tool registry are configuration. A bad configuration weakens the invariants. Configuration changes are audited, but they are not validated against a formal model.
- Consent evidence is a deterministic check of an affirmative caller message. It is not a cryptographic consent receipt. A production system should use signed consent capture.
