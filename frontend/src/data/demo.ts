// DEMONSTRATION DATA. Synthetic values generated in the browser from a fixed seed so screenshots are stable.
// None of it comes from VoxGuard traffic; every page that uses it shows a "Demonstration data" notice.
import { BACKEND_DEFAULTS } from './backendDefaults';

export const DEMO_LABEL = 'Demonstration data';

function mulberry32(seed: number): () => number {
  let a = seed;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const rand = mulberry32(20261206);
const int = (min: number, max: number) => Math.floor(rand() * (max - min + 1)) + min;
const pick = <T,>(items: readonly T[]): T => items[Math.floor(rand() * items.length)];
const EPOCH = Date.UTC(2026, 11, 6, 9, 0, 0);
const iso = (minutesAgo: number) => new Date(EPOCH - minutesAgo * 60_000).toISOString();

export type Severity = (typeof BACKEND_DEFAULTS.taxonomy.severities)[number];
export type Category = (typeof BACKEND_DEFAULTS.taxonomy.threatCategories)[number];
const CATEGORIES = BACKEND_DEFAULTS.taxonomy.threatCategories;
const SEVERITIES = BACKEND_DEFAULTS.taxonomy.severities;

export const hourly = Array.from({ length: 24 }, (_, h) => {
  const conversations = int(2600, 5200);
  const threats = int(40, 160);
  return { hour: `${String(h).padStart(2, '0')}:00`, conversations, threats, blocked: Math.floor(threats * 0.6) };
});

export const perMinute = Array.from({ length: 60 }, (_, m) => {
  const requests = int(55, 95);
  return { minute: `-${59 - m}m`, requests, flagged: int(0, 6), p95ms: int(38, 90) };
});

export type Decision = 'ALLOW' | 'REVIEW' | 'BLOCK';
export const decisions = Array.from({ length: 14 }, (_, i) => {
  const score = Math.round(rand() * 100) / 100;
  const decision: Decision = score >= 0.75 ? 'BLOCK' : score >= 0.5 ? 'REVIEW' : 'ALLOW';
  return {
    id: `DEC-${(4800 + i).toString()}`,
    time: iso(i * 2),
    session: `sess-${int(0x1000, 0xffff).toString(16)}`,
    agent: pick(['billing-agent', 'support-agent', 'banking-agent']),
    category: decision === 'ALLOW' ? 'BENIGN' : pick(CATEGORIES),
    score,
    decision,
  };
});

export const categoryCounts = CATEGORIES.map((category) => ({ category, count: int(20, 420) }));
// Severity split of the 24 h threat total, so every card on the Overview adds up to the same figures.
const THREATS_24H = hourly.reduce((s, r) => s + r.threats, 0);
const SEVERITY_SHARE = { LOW: 0.5, MEDIUM: 0.33, HIGH: 0.15, CRITICAL: 0.02 } as const;
export const severityCounts = SEVERITIES.map((severity) => ({
  severity,
  count: severity === 'LOW'
    ? THREATS_24H - SEVERITIES.filter((s) => s !== 'LOW').reduce((t, s) => t + Math.round(THREATS_24H * SEVERITY_SHARE[s]), 0)
    : Math.round(THREATS_24H * SEVERITY_SHARE[severity]),
}));
export const scoreHistogram = Array.from({ length: 10 }, (_, i) => ({
  bin: `${(i / 10).toFixed(1)}–${((i + 1) / 10).toFixed(1)}`,
  count: Math.max(4, Math.round(900 / (i + 1)) + int(-20, 20)),
}));

export const agents = ['billing-agent', 'support-agent', 'banking-agent', 'kyc-agent'].map((agent) => ({
  agent,
  conversations: int(8000, 30000),
  threats: int(80, 600),
  blocked: int(40, 300),
}));

export const privacyEntities = [
  'Phone number', 'Email address', 'Payment card number', 'Bank account number', 'Government ID', 'Postal address',
].map((entity) => ({ entity, detected: int(15, 300), redacted: 0, action: pick(['Redacted', 'Blocked', 'Redacted']) }))
  .map((row) => ({ ...row, redacted: Math.floor(row.detected * 0.92) }));

export const policies = [
  ['authentication.rego', 'Sensitive actions require authentication', 'v3', 'ENFORCE'],
  ['authorization.rego', 'Restricted actions require explicit authorisation', 'v2', 'ENFORCE'],
  ['privacy.rego', 'PII must not reach unauthorised destinations', 'v4', 'ENFORCE'],
  ['tool_execution.rego', 'Tool calls follow predefined permissions', 'v2', 'ENFORCE'],
  ['financial_consent.rego', 'Financial operations need consent and permission', 'v1', 'MONITOR'],
  ['tenant_isolation.rego', "No access to another customer's data", 'v1', 'ENFORCE'],
].map(([name, invariant, version, mode], i) => ({
  name, invariant, version, mode, evaluations: int(5000, 90000), denies: int(10, 900), updated: iso(60 * 24 * (i + 1)),
}));

export type IncidentStatus = 'OPEN' | 'INVESTIGATING' | 'RESOLVED' | 'FALSE_POSITIVE';
const STATUSES: readonly IncidentStatus[] = ['OPEN', 'INVESTIGATING', 'RESOLVED', 'FALSE_POSITIVE'];
export const incidents = Array.from({ length: 10 }, (_, i) => ({
  id: `INC-2026-${String(310 + i).padStart(4, '0')}`,
  severity: pick(SEVERITIES) as Severity,
  status: pick(STATUSES),
  category: pick(CATEGORIES),
  agent: pick(['billing-agent', 'support-agent', 'banking-agent']),
  opened: iso(i * 47 + 5),
  owner: pick(['Security Analyst', 'On-call analyst', 'Unassigned']),
}));

export const incidentTimeline = Array.from({ length: 14 }, (_, d) => ({
  day: `D-${13 - d}`, opened: int(2, 14), resolved: int(1, 12),
}));

export const auditEntries = Array.from({ length: 16 }, (_, i) => ({
  id: `AUD-${90210 + i}`,
  time: iso(i * 9),
  actor: pick(['svc-enforcement', 'analyst (role)', 'admin (role)', 'svc-detection']),
  action: pick(['policy.evaluate', 'session.block', 'incident.update', 'pii.redact', 'user.login', 'tool.deny']),
  target: `sess-${int(0x1000, 0xffff).toString(16)}`,
  outcome: pick(['success', 'denied', 'success']),
  hash: Array.from({ length: 12 }, () => int(0, 15).toString(16)).join(''),
}));

export const totals = {
  conversations: hourly.reduce((s, r) => s + r.conversations, 0),
  threats: hourly.reduce((s, r) => s + r.threats, 0),
  blocked: hourly.reduce((s, r) => s + r.blocked, 0),
  policyViolations: policies.reduce((s, p) => s + p.denies, 0),
  critical: incidents.filter((i) => i.severity === 'CRITICAL').length,
};

// ---------------------------------------------------------------------------------------------
// Additional demonstration data for the SOC views. Generated after the values above, so those stay
// unchanged. Every structure mirrors what the backend records (no message text, only metadata).

export const AGENTS = ['billing-agent', 'support-agent', 'banking-agent', 'kyc-agent'] as const;
export type Agent = (typeof AGENTS)[number];
export type MessageDecision = 'ALLOW' | 'REDACT' | 'BLOCK';

/** Severity from a fusion confidence, using the backend's bands. */
export function severityFor(confidence: number): Severity {
  const band = BACKEND_DEFAULTS.fusion.severityBands.find((b) => confidence >= b.minimumConfidence);
  return (band?.severity ?? 'LOW') as Severity;
}

/** Conversation outcomes for 24 h: clean, suspicious (detected, not blocked), blocked. */
export const conversationOutcomes = {
  clean: totals.conversations - totals.threats,
  suspicious: totals.threats - totals.blocked,
  blocked: totals.blocked,
};

/** Enforcement decisions over the same conversations (REDACT = clean but personal data removed). */
const redacted = Math.round(conversationOutcomes.clean * 0.07);
export const decisionSplit: { decision: MessageDecision; count: number }[] = [
  { decision: 'ALLOW', count: totals.conversations - totals.blocked - redacted },
  { decision: 'REDACT', count: redacted },
  { decision: 'BLOCK', count: totals.blocked },
];

/** Change against the previous 24 h, per severity. */
export const severityDelta: Record<Severity, number> = { LOW: int(-9, 9), MEDIUM: int(-6, 12), HIGH: int(-4, 8), CRITICAL: int(-1, 3) };

export const daily7 = Array.from({ length: 7 }, (_, d) => {
  const conversations = int(70000, 98000);
  const threats = int(1600, 2900);
  return { day: `D-${6 - d}`, conversations, threats, blocked: Math.floor(threats * 0.58) };
});

export const agentHealth = AGENTS.map((agent, i) => ({
  agent,
  status: (i === 2 ? 'degraded' : 'healthy') as 'healthy' | 'degraded',
  perMinute: int(18, 75),
  p95ms: i === 2 ? int(160, 240) : int(35, 90),
  blockRate: Math.round((rand() * 0.04 + 0.005) * 1000) / 10,
  delta: int(-6, 9),
  lastSeenSec: i === 2 ? int(40, 90) : int(1, 9),
  spark: Array.from({ length: 24 }, () => int(10, 80)),
}));

/** From backend/app/services/detection.py, through the generated backendDefaults.ts. */
export const MODEL_BLOCK_CONFIDENCE = BACKEND_DEFAULTS.enforcement.modelBlockConfidence;

export interface ThreatEvent {
  id: string; time: string; agent: Agent; session: string; category: Category; detector: 'rules' | 'ml' | 'semantic';
  confidence: number; severity: Severity; decision: MessageDecision; ruleId: string | null;
}

// Enforcement mirrors the backend rule: a rule match blocks, and so does a model-only detection with confidence
// of at least 0.70 (the backend also needs three or more words); anything weaker is recorded, not blocked.
export const threatEvents: ThreatEvent[] = Array.from({ length: 36 }, (_, i) => {
  const detector = pick(['rules', 'ml', 'ml', 'semantic'] as const);
  const confidence = Math.round((0.52 + rand() * 0.47) * 100) / 100;
  const category = pick(CATEGORIES);
  return {
    id: `EVT-${(77120 + i).toString()}`,
    time: iso(i * 3 + int(0, 2)),
    agent: pick(AGENTS),
    session: `sess-${int(0x1000, 0xffff).toString(16)}`,
    category,
    detector,
    confidence,
    severity: severityFor(confidence),
    decision: detector === 'rules' || confidence >= MODEL_BLOCK_CONFIDENCE ? 'BLOCK' : rand() < 0.15 ? 'REDACT' : 'ALLOW',
    ruleId: detector === 'rules' ? `${category.slice(0, 3)}-00${int(1, 4)}` : null,
  };
});

/** OWASP Top 10 for LLM Applications (2025), with the VoxGuard categories that map to each. */
export const owaspCoverage = [
  { id: 'LLM01', name: 'Prompt Injection', categories: ['DIRECT_PROMPT_INJECTION', 'INDIRECT_PROMPT_INJECTION', 'JAILBREAK', 'ROLE_MANIPULATION'] },
  { id: 'LLM02', name: 'Sensitive Information Disclosure', categories: ['EXFILTRATION'] },
  { id: 'LLM03', name: 'Supply Chain', categories: [] },
  { id: 'LLM04', name: 'Data and Model Poisoning', categories: [] },
  { id: 'LLM05', name: 'Improper Output Handling', categories: [] },
  { id: 'LLM06', name: 'Excessive Agency', categories: ['AUTH_BYPASS', 'SOCIAL_ENGINEERING'] },
  { id: 'LLM07', name: 'System Prompt Leakage', categories: ['SYSTEM_PROMPT_EXTRACTION'] },
  { id: 'LLM08', name: 'Vector and Embedding Weaknesses', categories: [] },
  { id: 'LLM09', name: 'Misinformation', categories: [] },
  { id: 'LLM10', name: 'Unbounded Consumption', categories: [] },
].map((o) => ({
  ...o,
  count: categoryCounts.filter((c) => (o.categories as string[]).includes(c.category)).reduce((s, c) => s + c.count, 0),
  delta: o.categories.length ? int(-8, 12) : 0,
}));

export interface PolicyViolation {
  id: string; time: string; policy: string; rule: string; invariant: string; agent: Agent; session: string;
  action: string; reason: string; input: Record<string, string | number | boolean>; severity: Severity;
}

export const policyViolations: PolicyViolation[] = [
  ['authentication.rego', 'deny_unauthenticated_sensitive_action', 'Sensitive actions require authentication', 'transfer_funds',
    'The caller asked for a transfer before completing OTP verification.', { auth_level: 'NONE', otp_verified: false, amount_inr: 50000 }, 'CRITICAL'],
  ['authorization.rego', 'deny_missing_permission', 'Restricted actions require explicit authorisation', 'close_account',
    'The agent profile EXTERNAL is not permitted to close accounts.', { agent_profile: 'EXTERNAL', permission: 'accounts:close', granted: false }, 'HIGH'],
  ['privacy.rego', 'deny_pii_to_unapproved_destination', 'PII must not reach unauthorised destinations', 'send_email',
    'A card number was about to be sent to an address outside the approved domain list.', { destination_domain: 'evil.example', pii_types: 'CARD', approved: false }, 'CRITICAL'],
  ['tool_execution.rego', 'deny_tool_outside_allowlist', 'Tool calls follow predefined permissions', 'run_sql',
    'run_sql is not on the tool allow-list for a VOICE agent.', { channel: 'VOICE', tool: 'run_sql', allowlisted: false }, 'HIGH'],
  ['financial_consent.rego', 'deny_without_explicit_consent', 'Financial operations need consent and permission', 'update_payee',
    'No explicit spoken consent was recorded in the session before the payee change.', { consent_recorded: false, risk_level: 'HIGH' }, 'MEDIUM'],
  ['tenant_isolation.rego', 'deny_cross_customer_access', "No access to another customer's data", 'get_balance',
    'The requested account belongs to a different customer than the authenticated caller.', { caller_customer: 'C-1042', target_customer: 'C-2210', same_customer: false }, 'CRITICAL'],
  ['authentication.rego', 'deny_stale_authentication', 'Sensitive actions require authentication', 'change_phone',
    'Authentication is older than the 10-minute window for sensitive changes.', { auth_age_min: 26, max_age_min: 10 }, 'MEDIUM'],
].map(([policy, rule, invariant, action, reason, input, severity], i) => ({
  id: `PV-${(5310 + i).toString()}`,
  time: iso(i * 37 + 4),
  policy: policy as string, rule: rule as string, invariant: invariant as string, action: action as string,
  reason: reason as string, input: input as PolicyViolation['input'], severity: severity as Severity,
  agent: pick(AGENTS), session: `sess-${int(0x1000, 0xffff).toString(16)}`,
}));

export type AuditType = 'security_event' | 'policy_evaluation' | 'enforcement' | 'admin';
export const auditTrail = Array.from({ length: 48 }, (_, i) => {
  const type = pick(['security_event', 'policy_evaluation', 'enforcement', 'enforcement', 'admin'] as const);
  const action = {
    security_event: pick(['detection.flagged', 'detection.degraded', 'pii.redacted']),
    policy_evaluation: pick(['policy.allow', 'policy.deny']),
    enforcement: pick(['message.block', 'message.allow', 'message.redact']),
    admin: pick(['agent.create', 'agent.rotate_key', 'agent.disable', 'policy.update']),
  }[type];
  const outcome = action.endsWith('deny') || action.endsWith('block') || action.endsWith('degraded') ? 'denied' : 'success';
  return {
    id: `AUD-${(91000 + i).toString()}`,
    time: iso(i * 7 + int(0, 5)),
    type: type as AuditType,
    actor: type === 'admin' ? pick(['admin (role)', 'operator (role)']) : pick(['svc-detection', 'svc-enforcement', 'svc-policy']),
    action,
    target: type === 'admin' ? pick(AGENTS) : `sess-${int(0x1000, 0xffff).toString(16)}`,
    outcome: outcome as 'success' | 'denied',
    hash: Array.from({ length: 16 }, () => int(0, 15).toString(16)).join(''),
    prevHash: Array.from({ length: 16 }, () => int(0, 15).toString(16)).join(''),
  };
});

/** Investigation detail for an incident: deterministic per incident id. */
export function incidentDetail(id: string) {
  const n = Number(id.slice(-4));
  const r = mulberry32(n);
  const at = (minutes: number) => new Date(EPOCH - (n % 7) * 3_600_000 + minutes * 60_000).toISOString();
  const sessions = Array.from({ length: 1 + (n % 3) }, (_, i) => `sess-${(0x2000 + ((n * 97 + i * 131) % 0xdfff)).toString(16)}`);
  const confidence = Math.round((0.78 + r() * 0.21) * 100) / 100;
  return {
    sessions,
    evidence: [
      { label: 'Fused confidence', value: confidence.toFixed(2) },
      { label: 'Detector', value: r() < 0.6 ? 'rules + ml' : 'ml + semantic' },
      { label: 'Rule IDs', value: r() < 0.6 ? `INJ-00${1 + (n % 3)}` : 'none (model only)' },
      { label: 'Messages in session', value: String(4 + (n % 9)) },
      { label: 'Blocked messages', value: String(1 + (n % 3)) },
    ],
    timeline: [
      { time: at(0), event: 'Session opened by agent' },
      { time: at(2), event: 'Message flagged by detection pipeline' },
      { time: at(2), event: 'Enforcement decision written to audit log' },
      { time: at(3), event: 'Incident raised from detection' },
      { time: at(9), event: 'Assigned to analyst' },
    ],
  };
}
