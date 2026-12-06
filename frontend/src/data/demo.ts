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
export const severityCounts = SEVERITIES.map((severity, i) => ({ severity, count: [610, 240, 95, 18][i] }));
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
