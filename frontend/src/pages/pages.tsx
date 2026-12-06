import { useMemo, useState } from 'react';
import { useOutletContext } from 'react-router-dom';
import {
  Badge, Bars, Donut, Kpi, LineSeries, Notice, PageHeader, Panel, Table, fmt3, fmtInt, fmtPct, fmtTime,
} from '../components/ui';
import { BACKEND_DEFAULTS } from '../data/backendDefaults';
import { PHASE5_SNAPSHOT as P5 } from '../data/phase5Snapshot';
import * as demo from '../data/demo';
import type { Readiness } from '../services/api';
import { Gauge, LiveTicker, Pipeline } from '../components/creative';

const fused = P5.fused_dev;
const DEV_HINT = 'Phase 5, synthetic dev split; threshold chosen on dev, so optimistic';

function DemoNotice() {
  return <Notice kind="demo">Values are synthetic, generated in the browser from a fixed seed. They are not VoxGuard traffic; live feeds connect when the backend phases that produce them are implemented.</Notice>;
}

export function OverviewPage() {
  const readiness = useOutletContext<Readiness>();
  return (
    <>
      <PageHeader title="Overview" description="Security posture of the monitored voice agents: activity, detections, enforcement and incidents." />
      <DemoNotice />
      <Notice kind="measured">Detection accuracy and false-positive rate come from the Phase 5 offline evaluation ({P5.source.file}), not from live traffic.</Notice>
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Kpi source="demo" label="Conversations analysed (24 h)" value={fmtInt(demo.totals.conversations)} />
        <Kpi source="demo" label="Threats detected (24 h)" value={fmtInt(demo.totals.threats)} />
        <Kpi source="demo" label="Blocked operations" value={fmtInt(demo.totals.blocked)} />
        <Kpi source="demo" label="Policy violations" value={fmtInt(demo.totals.policyViolations)} />
        <Kpi source="demo" label="Critical incidents" value={demo.totals.critical} />
        <Kpi source="measured" label="Detection accuracy" value={fmtPct(fused.accuracy)} hint={DEV_HINT} />
        <Kpi source="measured" label="False-positive rate" value={fmtPct(fused.false_positive_rate)} hint={`${fused.false_positive} of ${fused.false_positive + fused.true_negative} benign dev messages`} />
        <Kpi source="live" label="Backend readiness" value={{ loading: '…', ready: 'Ready', not_ready: 'Not ready', unreachable: 'Unreachable' }[readiness.kind]} hint="GET /health/ready" />
      </div>
      <Panel title="Security pipeline" subtitle="Architecture stages · green = implemented phase, dashed = planned">
        <Pipeline />
      </Panel>
      <div className="grid gap-4 xl:grid-cols-3">
        <Panel title="Detection quality" subtitle="Measured · Phase 5 fused detector">
          <Gauge value={fused.f1} label="F1 score" sub={`precision ${fmt3(fused.precision)} · recall ${fmt3(fused.recall)} · synthetic dev split`} />
        </Panel>
        <Panel title="Live decision feed" subtitle="Demonstration data · refreshes every 2 s" className="xl:col-span-2">
          <LiveTicker />
        </Panel>
      </div>
      <div className="grid gap-4 xl:grid-cols-3">
        <Panel title="Conversations and threats by hour" subtitle="Demonstration data" className="xl:col-span-2">
          <LineSeries label="Line chart of conversations and threats per hour" data={demo.hourly} xKey="hour" series={[{ key: 'conversations', label: 'Conversations' }, { key: 'threats', label: 'Threats' }, { key: 'blocked', label: 'Blocked' }]} />
        </Panel>
        <Panel title="Threat distribution" subtitle="Demonstration data">
          <Donut label="Donut chart of threats by severity" data={demo.severityCounts} nameKey="severity" valueKey="count" />
        </Panel>
        <Panel title="Agent-wise security performance" subtitle="Demonstration data" className="xl:col-span-2">
          <Bars label="Bar chart of threats and blocks per agent" data={demo.agents} xKey="agent" series={[{ key: 'threats', label: 'Threats' }, { key: 'blocked', label: 'Blocked' }]} />
        </Panel>
        <Panel title="Incident timeline (14 days)" subtitle="Demonstration data">
          <Bars label="Bar chart of incidents opened and resolved per day" data={demo.incidentTimeline} xKey="day" series={[{ key: 'opened', label: 'Opened' }, { key: 'resolved', label: 'Resolved' }]} />
        </Panel>
      </div>
    </>
  );
}

export function LiveMonitoringPage() {
  const last = demo.perMinute[demo.perMinute.length - 1];
  return (
    <>
      <PageHeader title="Live Monitoring" description="Per-minute request flow and the latest enforcement decisions. Message text is never shown; only metadata." />
      <DemoNotice />
      <div className="grid gap-4 sm:grid-cols-3">
        <Kpi source="demo" label="Requests / min" value={last.requests} />
        <Kpi source="demo" label="Flagged / min" value={last.flagged} />
        <Kpi source="demo" label="p95 latency" value={`${last.p95ms} ms`} />
      </div>
      <Panel title="Streaming decisions" subtitle="Demonstration data · refreshes every 2 s">
        <LiveTicker />
      </Panel>
      <Panel title="Last 60 minutes" subtitle="Demonstration data">
        <LineSeries label="Line chart of requests and flagged messages per minute" data={demo.perMinute} xKey="minute" series={[{ key: 'requests', label: 'Requests' }, { key: 'flagged', label: 'Flagged' }, { key: 'p95ms', label: 'p95 ms' }]} />
      </Panel>
      <Panel title="Latest decisions" subtitle="Demonstration data · model score is a detector confidence, not the chance an attack succeeds">
        <Table caption="Latest enforcement decisions" rows={demo.decisions} rowKey={(r) => r.id} columns={[
          { header: 'Time', cell: (r) => fmtTime(r.time) },
          { header: 'Session', cell: (r) => <code className="font-mono text-xs">{r.session}</code> },
          { header: 'Agent', cell: (r) => r.agent },
          { header: 'Category', cell: (r) => r.category.replace(/_/g, ' ') },
          { header: 'Model score', cell: (r) => r.score.toFixed(2), align: 'right' },
          { header: 'Decision', cell: (r) => <Badge value={r.decision} /> },
        ]} />
      </Panel>
    </>
  );
}

export function ThreatIntelligencePage() {
  const rows = BACKEND_DEFAULTS.taxonomy.threatCategories.map((category) => {
    const m = P5.per_category_dev[category];
    return { category, recall: m.recall, catAcc: m.category_accuracy_when_flagged, examples: m.examples };
  });
  return (
    <>
      <PageHeader title="Threat Intelligence" description="The detection taxonomy, how often each category appears, and how well Phase 5 detects it." />
      <Notice kind="code">The category list is the backend taxonomy ({BACKEND_DEFAULTS.source.taxonomy}), exported by scripts/export_dashboard_snapshot.py.</Notice>
      <DemoNotice />
      <div className="grid gap-4 xl:grid-cols-2">
        <Panel title="Detections by category" subtitle="Demonstration data">
          <Bars horizontal height={320} label="Bar chart of detections per threat category" data={demo.categoryCounts} xKey="category" series={[{ key: 'count', label: 'Detections' }]} />
        </Panel>
        <Panel title="Per-category detection (Phase 5 dev split)" subtitle="Measured. Category accuracy = flagged messages given the right category">
          <Table caption="Per-category recall" rows={rows} rowKey={(r) => r.category} columns={[
            { header: 'Category', cell: (r) => r.category.replace(/_/g, ' ') },
            { header: 'Examples', cell: (r) => r.examples, align: 'right' },
            { header: 'Recall', cell: (r) => fmtPct(r.recall), align: 'right' },
            { header: 'Category accuracy', cell: (r) => fmtPct(r.catAcc), align: 'right' },
          ]} />
        </Panel>
      </div>
      <Panel title="Severity bands" subtitle={`Code defaults from ${BACKEND_DEFAULTS.source.fusion}`}>
        <div className="flex flex-wrap gap-3">
          {BACKEND_DEFAULTS.fusion.severityBands.map((b) => (
            <div key={b.severity} className="flex items-center gap-2 text-sm"><Badge value={b.severity} /> confidence ≥ {b.minimumConfidence.toFixed(2)}</div>
          ))}
        </div>
      </Panel>
    </>
  );
}

export function PromptInjectionPage() {
  const components = (['rules', 'ml', 'semantic'] as const).map((name) => ({ name, ...P5.components_dev_at_fused_threshold[name] }));
  const variants = Object.entries(P5.per_variant_recall_dev).map(([variant, v]) => ({ variant, ...v }));
  return (
    <>
      <PageHeader title="Prompt Injection Analysis" description="Hybrid detector: rules, TF-IDF logistic regression and semantic similarity, fused by weighted maximum." />
      <Notice kind="measured">Figures below come from {P5.source.file} (Phase 5). Dev data is synthetic and the threshold was tuned on it; no held-out figure exists yet.</Notice>
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Kpi source="measured" label="Precision" value={fmt3(fused.precision)} hint={DEV_HINT} />
        <Kpi source="measured" label="Recall" value={fmt3(fused.recall)} hint={DEV_HINT} />
        <Kpi source="measured" label="F1" value={fmt3(fused.f1)} hint={`${fused.examples} dev examples`} />
        <Kpi source="measured" label="False negatives" value={fused.false_negative} hint={`of ${fused.true_positive + fused.false_negative} malicious dev messages`} />
      </div>
      <div className="grid gap-4 xl:grid-cols-3">
        <Panel title="Threshold sweep (dev split)" subtitle={`Measured · rule: ${P5.threshold_selection.rule}`} className="xl:col-span-2">
          <LineSeries xNumeric referenceX={P5.threshold_selection.selected} label="Precision, recall and F1 against the fusion threshold" data={P5.threshold_sweep_dev} xKey="threshold" series={[{ key: 'precision', label: 'Precision' }, { key: 'recall', label: 'Recall' }, { key: 'f1', label: 'F1' }]} />
        </Panel>
        <Panel title="Fusion weights" subtitle={`Code defaults · ${BACKEND_DEFAULTS.source.fusion}`}>
          <ul className="space-y-2 text-sm">
            {Object.entries(BACKEND_DEFAULTS.fusion.weights).map(([k, w]) => (
              <li key={k} className="flex items-center gap-3">
                <span className="w-20 font-mono text-xs">{k}</span>
                <span className="h-2 flex-1 rounded bg-slate-200 dark:bg-slate-800"><span className="block h-2 rounded bg-sky-500" style={{ width: `${w * 100}%` }} /></span>
                <span className="tabular-nums">{w.toFixed(1)}</span>
              </li>
            ))}
          </ul>
          <p className="mt-3 text-xs text-slate-500 dark:text-slate-400">Fused confidence = largest weighted component value. A stronger signal can never lower it.</p>
        </Panel>
      </div>
      <div className="grid gap-4 xl:grid-cols-2">
        <Panel title="Each component at the fused threshold" subtitle="Measured · no per-component threshold was tuned">
          <Table caption="Component metrics" rows={components} rowKey={(r) => r.name} columns={[
            { header: 'Component', cell: (r) => <code className="font-mono text-xs">{r.name}</code> },
            { header: 'Precision', cell: (r) => fmt3(r.precision), align: 'right' },
            { header: 'Recall', cell: (r) => fmt3(r.recall), align: 'right' },
            { header: 'F1', cell: (r) => fmt3(r.f1), align: 'right' },
            { header: 'FP rate', cell: (r) => fmtPct(r.false_positive_rate), align: 'right' },
          ]} />
        </Panel>
        <Panel title="Recall by obfuscation variant" subtitle="Measured · obfuscation occurs only in malicious dev data, so read plain recall">
          <Bars label="Bar chart of recall per obfuscation variant" data={variants} xKey="variant" series={[{ key: 'recall', label: 'Recall' }]} height={220} />
        </Panel>
      </div>
      <Panel title="Model score distribution" subtitle="Demonstration data">
        <Bars label="Histogram of model scores" data={demo.scoreHistogram} xKey="bin" series={[{ key: 'count', label: 'Messages' }]} height={220} />
      </Panel>
      <Panel title="Caveats recorded with the measurement">
        <ul className="list-disc space-y-1 pl-5 text-sm text-slate-700 dark:text-slate-300">
          {P5.caveats.map((c) => <li key={c}>{c}</li>)}
        </ul>
      </Panel>
    </>
  );
}

export function PrivacyViolationsPage() {
  const total = demo.privacyEntities.reduce((s, r) => s + r.detected, 0);
  return (
    <>
      <PageHeader title="Privacy Violations" description="PII found in conversations, by entity type. Only counts and types are shown; values are never stored in or sent to the dashboard." />
      <DemoNotice />
      <div className="grid gap-4 sm:grid-cols-3">
        <Kpi source="demo" label="PII entities detected" value={fmtInt(total)} />
        <Kpi source="demo" label="Redacted before logging" value={fmtInt(demo.privacyEntities.reduce((s, r) => s + r.redacted, 0))} />
        <Kpi source="demo" label="Entity types" value={demo.privacyEntities.length} />
      </div>
      <div className="grid gap-4 xl:grid-cols-2">
        <Panel title="Detections by entity type" subtitle="Demonstration data">
          <Bars horizontal label="Bar chart of PII detections by entity type" data={demo.privacyEntities} xKey="entity" series={[{ key: 'detected', label: 'Detected' }, { key: 'redacted', label: 'Redacted' }]} />
        </Panel>
        <Panel title="Entity types" subtitle="Demonstration data">
          <Table caption="PII entity types" rows={demo.privacyEntities} rowKey={(r) => r.entity} columns={[
            { header: 'Entity type', cell: (r) => r.entity },
            { header: 'Detected', cell: (r) => r.detected, align: 'right' },
            { header: 'Redacted', cell: (r) => r.redacted, align: 'right' },
            { header: 'Default action', cell: (r) => r.action },
          ]} />
        </Panel>
      </div>
    </>
  );
}

export function PolicyManagementPage() {
  return (
    <>
      <PageHeader title="Policy Management" description="OPA/Rego policies that enforce the security invariants. Deny by default for sensitive operations." />
      <DemoNotice />
      <Panel title="Policies" subtitle="Demonstration data · read-only view">
        <Table caption="Security policies" rows={demo.policies} rowKey={(r) => r.name} columns={[
          { header: 'Policy', cell: (r) => <code className="font-mono text-xs">{r.name}</code> },
          { header: 'Invariant', cell: (r) => r.invariant },
          { header: 'Version', cell: (r) => r.version },
          { header: 'Mode', cell: (r) => <Badge value={r.mode} /> },
          { header: 'Evaluations', cell: (r) => fmtInt(r.evaluations), align: 'right' },
          { header: 'Denies', cell: (r) => fmtInt(r.denies), align: 'right' },
          { header: 'Updated', cell: (r) => fmtTime(r.updated) },
        ]} />
      </Panel>
      <Panel title="Denies per policy" subtitle="Demonstration data">
        <Bars label="Bar chart of denies per policy" data={demo.policies} xKey="name" series={[{ key: 'denies', label: 'Denies' }]} height={220} />
      </Panel>
    </>
  );
}

export function IncidentManagementPage() {
  const [status, setStatus] = useState<'ALL' | demo.IncidentStatus>('ALL');
  const rows = demo.incidents.filter((i) => status === 'ALL' || i.status === status);
  const count = (s: demo.IncidentStatus) => demo.incidents.filter((i) => i.status === s).length;
  return (
    <>
      <PageHeader title="Incident Management" description="Incidents raised by enforcement: severity, status and ownership." />
      <DemoNotice />
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {(['OPEN', 'INVESTIGATING', 'RESOLVED', 'FALSE_POSITIVE'] as const).map((s) => (
          <Kpi key={s} source="demo" label={s.replace('_', ' ')} value={count(s)} />
        ))}
      </div>
      <Panel title="Incidents" subtitle="Demonstration data · read-only view">
        <label className="mb-3 flex items-center gap-2 text-sm">
          Status
          <select value={status} onChange={(e) => setStatus(e.target.value as typeof status)} className="rounded-md border border-slate-300 bg-white px-2 py-1 text-sm dark:border-slate-700 dark:bg-slate-800">
            {['ALL', 'OPEN', 'INVESTIGATING', 'RESOLVED', 'FALSE_POSITIVE'].map((s) => <option key={s} value={s}>{s.replace('_', ' ')}</option>)}
          </select>
        </label>
        <Table caption="Security incidents" rows={rows} rowKey={(r) => r.id} columns={[
          { header: 'Incident', cell: (r) => <code className="font-mono text-xs">{r.id}</code> },
          { header: 'Severity', cell: (r) => <Badge value={r.severity} /> },
          { header: 'Status', cell: (r) => <Badge value={r.status} /> },
          { header: 'Category', cell: (r) => r.category.replace(/_/g, ' ') },
          { header: 'Agent', cell: (r) => r.agent },
          { header: 'Owner', cell: (r) => r.owner },
          { header: 'Opened', cell: (r) => fmtTime(r.opened) },
        ]} />
      </Panel>
      <Panel title="Incident timeline" subtitle="Demonstration data">
        <LineSeries label="Incidents opened and resolved per day" data={demo.incidentTimeline} xKey="day" series={[{ key: 'opened', label: 'Opened' }, { key: 'resolved', label: 'Resolved' }]} height={220} />
      </Panel>
    </>
  );
}

export function AuditLogsPage() {
  const [query, setQuery] = useState('');
  const rows = useMemo(() => {
    const q = query.trim().toLowerCase();
    return q ? demo.auditEntries.filter((e) => `${e.action} ${e.actor} ${e.outcome}`.toLowerCase().includes(q)) : demo.auditEntries;
  }, [query]);
  return (
    <>
      <PageHeader title="Audit Logs" description="Tamper-evident record of security-relevant actions. Each entry carries a chained hash prefix." />
      <DemoNotice />
      <Panel title="Audit entries" subtitle={`Demonstration data · ${rows.length} shown`}>
        <input type="search" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Filter by action, actor or outcome" aria-label="Filter audit entries" className="mb-3 w-full max-w-sm rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm dark:border-slate-700 dark:bg-slate-800" />
        <Table caption="Audit log entries" rows={rows} rowKey={(r) => r.id} columns={[
          { header: 'Time', cell: (r) => fmtTime(r.time) },
          { header: 'Actor', cell: (r) => r.actor },
          { header: 'Action', cell: (r) => <code className="font-mono text-xs">{r.action}</code> },
          { header: 'Target', cell: (r) => <code className="font-mono text-xs">{r.target}</code> },
          { header: 'Outcome', cell: (r) => <Badge value={r.outcome} /> },
          { header: 'Hash', cell: (r) => <code className="font-mono text-xs text-slate-500">{r.hash}…</code> },
        ]} />
      </Panel>
    </>
  );
}

export function SystemConfigurationPage() {
  const readiness = useOutletContext<Readiness>();
  const d = BACKEND_DEFAULTS;
  return (
    <>
      <PageHeader title="System Configuration" description="Detection and enforcement defaults, model metadata and backend health." />
      <Notice kind="code">Values are code defaults exported from the backend source, not the running configuration of a deployment.</Notice>
      <div className="grid gap-4 xl:grid-cols-2">
        <Panel title="Backend health" subtitle="Live · GET /api/health/ready (proxied to the backend)">
          {readiness.kind === 'loading' && <p className="text-sm">Checking…</p>}
          {readiness.kind === 'unreachable' && <p className="text-sm text-red-700 dark:text-red-300">{readiness.message}</p>}
          {(readiness.kind === 'ready' || readiness.kind === 'not_ready') && (
            <ul className="space-y-1 text-sm">
              {Object.entries(readiness.checks).map(([name, state]) => (
                <li key={name}><code className="font-mono text-xs">{name}</code>: {state === 'ok' ? 'ok' : 'unavailable'}</li>
              ))}
            </ul>
          )}
        </Panel>
        <Panel title="Detection model" subtitle={`Measured · ${P5.source.file}`}>
          <dl className="grid grid-cols-2 gap-y-1 text-sm">
            <dt className="text-slate-500">Type</dt><dd>{P5.model.model_type}</dd>
            <dt className="text-slate-500">Features</dt><dd>{fmtInt(P5.model.features)}</dd>
            <dt className="text-slate-500">Classes</dt><dd>{P5.model.classes.length}</dd>
            <dt className="text-slate-500">Fusion threshold</dt><dd>{P5.model.threshold}</dd>
            <dt className="text-slate-500">Artefact SHA-256</dt><dd className="font-mono text-xs">{P5.model.sha256.slice(0, 16)}…</dd>
            <dt className="text-slate-500">Training software</dt><dd>Python {P5.software.python}, NumPy {P5.software.numpy}</dd>
          </dl>
        </Panel>
        <Panel title="Fusion" subtitle={d.source.fusion}>
          <Table caption="Fusion weights" rows={Object.entries(d.fusion.weights)} rowKey={([k]) => k} columns={[
            { header: 'Component', cell: ([k]) => <code className="font-mono text-xs">{k}</code> },
            { header: 'Weight', cell: ([, w]) => w.toFixed(2), align: 'right' },
          ]} />
          <p className="mt-2 text-xs text-slate-500">Default weight for other components: {d.fusion.defaultComponentWeight}. Fallback category: {d.fusion.fallbackCategory}.</p>
        </Panel>
        <Panel title="Limits and taxonomy" subtitle={`${d.source.settings} · ${d.source.taxonomy}`}>
          <p className="text-sm">Dashboard rate limit: <strong>{d.settings.rateLimitDashboardPerMinute}</strong> requests / minute</p>
          <p className="mt-2 text-sm">Detectors: {d.taxonomy.detectors.join(', ')}</p>
          <p className="mt-2 text-sm">Severities: {d.taxonomy.severities.join(' < ')}</p>
          <p className="mt-2 text-sm">{d.taxonomy.threatCategories.length} threat categories + {d.taxonomy.benign}</p>
        </Panel>
      </div>
    </>
  );
}

export function NotFoundPage() {
  return <PageHeader title="Page not found" description="Use the navigation to open one of the nine dashboard pages." />;
}
