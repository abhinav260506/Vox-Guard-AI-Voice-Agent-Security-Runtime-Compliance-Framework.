// The nine dashboard pages required by Phase 12 (docs/implementation_plan.md).
export const NAV_ITEMS = [
  { key: 'overview', path: '/', label: 'Overview' },
  { key: 'live', path: '/live', label: 'Live Monitoring' },
  { key: 'threats', path: '/threats', label: 'Threat Intelligence' },
  { key: 'injection', path: '/prompt-injection', label: 'Prompt Injection Analysis' },
  { key: 'privacy', path: '/privacy', label: 'Privacy Violations' },
  { key: 'policies', path: '/policies', label: 'Policy Management' },
  { key: 'incidents', path: '/incidents', label: 'Incident Management' },
  { key: 'audit', path: '/audit', label: 'Audit Logs' },
  { key: 'config', path: '/config', label: 'System Configuration' },
] as const;

export type NavKey = (typeof NAV_ITEMS)[number]['key'];
