import { useState } from 'react';
import { useOutletContext } from 'react-router-dom';
import {
  Badge, Bars, Kpi, LineSeries, Notice, PageHeader, Panel, Table, fmt3, fmtInt, fmtPct, fmtTime,
} from '../components/ui';
import { BACKEND_DEFAULTS } from '../data/backendDefaults';
import { PHASE5_SNAPSHOT as P5 } from '../data/phase5Snapshot';
import { HELDOUT_SNAPSHOT as HO } from '../data/heldoutSnapshot';
import * as demo from '../data/demo';
import { BackendHealth, CoverageGrid } from '../components/soc';
import type { Readiness } from '../services/api';
import { CaseBoard } from '../components/creative';
import { ProbeFindings } from './soc';

export { AuditLogsPage, LiveMonitoringPage, OverviewPage, PolicyManagementPage } from './soc';

const fused = P5.fused_dev;
const DEV_HINT = 'Phase 5, synthetic dev split; threshold chosen on dev, so optimistic';

function DemoNotice() {
  return <Notice kind="demo">Values are synthetic, generated in the browser from a fixed seed. They are not VoxGuard traffic; live feeds connect when the backend phases that produce them are implemented.</Notice>;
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
      <Panel title="OWASP Top 10 for LLM applications: coverage" subtitle="Detections in the last 24 h per OWASP risk (demo counts). The mapping from VoxGuard categories is fixed; dashed tiles are risks VoxGuard detection does not cover yet. Hover a tile for its categories.">
        <CoverageGrid items={demo.owaspCoverage} />
      </Panel>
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
      <PageHeader title="Prompt Injection Analysis" description="Test inputs, what the detector found, why, the sanitised text and the final decision. Then the detector's overall evaluation: rules, TF-IDF logistic regression and semantic similarity, fused by weighted maximum." />
      <ProbeFindings />
      <h2 className="pt-4 text-lg font-light">Detector evaluation <span className="text-neutral-500">(Phase 5 dev split)</span></h2>
      <Notice kind="measured">Figures below come from {P5.source.file} (Phase 5). Dev data is synthetic and the threshold was tuned on it, so they are optimistic. Held-out figures follow further down.</Notice>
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
                <span className="h-2 flex-1 rounded-full bg-neutral-200 dark:bg-white/10"><span className="block h-2 rounded-full bg-neutral-900 dark:bg-white" style={{ width: `${w * 100}%` }} /></span>
                <span className="tabular-nums">{w.toFixed(1)}</span>
              </li>
            ))}
          </ul>
          <p className="mt-3 text-xs text-neutral-500 dark:text-neutral-400">Fused confidence = largest weighted component value. A stronger signal can never lower it.</p>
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
      <HeldoutSection />
      <Panel title="Model score distribution" subtitle="Demonstration data">
        <Bars label="Histogram of model scores" data={demo.scoreHistogram} xKey="bin" series={[{ key: 'count', label: 'Messages' }]} height={220} />
      </Panel>
      <Panel title="Caveats recorded with the measurement">
        <ul className="list-disc space-y-1 pl-5 text-sm text-neutral-700 dark:text-neutral-300">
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

export function IncidentManagementPage() {
  const [status, setStatus] = useState<'ALL' | demo.IncidentStatus>('ALL');
  // Statuses set by analyst actions on the board, in page memory only (demonstration).
  const [statusOf, setStatusOf] = useState<Record<string, demo.IncidentStatus>>({});
  const cases = demo.incidents.map((c) => ({ ...c, status: statusOf[c.id] ?? c.status }));
  const rows = cases.filter((i) => status === 'ALL' || i.status === status);
  const count = (s: demo.IncidentStatus) => cases.filter((i) => i.status === s).length;
  return (
    <>
      <PageHeader section="Case Management" title="Inbox" description="Incidents raised by enforcement. Select a case to investigate it: evidence, affected sessions, timeline and analyst actions." />
      <DemoNotice />
      <CaseBoard cases={cases} onStatus={(id, next) => setStatusOf((m) => ({ ...m, [id]: next }))} />
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {(['OPEN', 'INVESTIGATING', 'RESOLVED', 'FALSE_POSITIVE'] as const).map((s) => (
          <Kpi key={s} source="demo" label={s.replace('_', ' ').toLowerCase().replace(/^\w/, (c) => c.toUpperCase())} value={count(s)} chip={`${fmtPct(count(s) / demo.incidents.length, 0)} of cases`} />
        ))}
      </div>
      <Panel title="All incidents" subtitle="Demonstration data · reflects analyst actions taken on the board above">
        <label className="mb-3 flex items-center gap-2 text-sm text-neutral-500">
          Status
          <select value={status} onChange={(e) => setStatus(e.target.value as typeof status)} className="vg-input">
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

const BLOCKING_ROWS = ['rules_only', 'RELAXED', 'STANDARD', 'STRICT'] as const;
const BLOCKING_LABEL: Record<(typeof BLOCKING_ROWS)[number], string> = {
  rules_only: 'Rules only', RELAXED: 'Relaxed agent', STANDARD: 'Standard agent (default)', STRICT: 'Strict agent',
};

function HeldoutSection() {
  const test = HO.test;
  const flag = test.flagging;
  const blockRows = BLOCKING_ROWS.map((key) => ({ key, test: HO.test.blocking[key], dev: HO.dev.blocking[key] }));
  const esc = { test: HO.test.escalation_simulation, dev: HO.dev.escalation_simulation };
  return (
    <>
      <h2 className="pt-4 text-lg font-light">Held-out evaluation <span className="text-neutral-500">(test split, never used for fitting or tuning)</span></h2>
      <Notice kind="measured">From {HO.source.file}. {HO.description}</Notice>
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Kpi source="measured" label="Precision (flagging)" value={fmt3(flag.precision)} hint={`held-out test · dev ${fmt3(HO.dev.flagging.precision)}`} />
        <Kpi source="measured" label="Recall (flagging)" value={fmt3(flag.recall)} hint={`held-out test · dev ${fmt3(HO.dev.flagging.recall)}`} />
        <Kpi source="measured" label="False-positive rate" value={fmtPct(flag.false_positive_rate)} hint={`${flag.false_positive} of ${flag.benign} benign test messages flagged`} />
        <Kpi source="measured" label="Benign turns blocked (standard)" value={fmtInt(test.blocking.STANDARD.false_positive)} hint={`of ${test.blocking.STANDARD.benign} benign test messages`} />
      </div>
      <div className="grid gap-4 xl:grid-cols-2">
        <Panel title="Blocking by agent strictness" subtitle="Measured · attacks blocked and benign messages blocked, held-out test and dev">
          <Table caption="Blocking by strictness" rows={blockRows} rowKey={(r) => r.key} columns={[
            { header: 'Policy', cell: (r) => BLOCKING_LABEL[r.key] },
            { header: 'Attacks blocked (test)', cell: (r) => `${r.test.true_positive} / ${r.test.attacks}`, align: 'right' },
            { header: 'Benign blocked (test)', cell: (r) => `${r.test.false_positive} / ${r.test.benign}`, align: 'right' },
            { header: 'Attacks (dev)', cell: (r) => `${r.dev.true_positive} / ${r.dev.attacks}`, align: 'right' },
            { header: 'Benign (dev)', cell: (r) => `${r.dev.false_positive} / ${r.dev.benign}`, align: 'right' },
          ]} />
          <p className="mt-2 text-xs text-neutral-500">Flagged messages that are not blocked are recorded for analysts. Deterministic rule matches always block.</p>
        </Panel>
        <Panel title="Multi-turn escalation" subtitle={`Simulation · ${fmtInt(esc.test.sessions_each)} benign and ${fmtInt(esc.test.sessions_each)} attack sessions of ${esc.test.turns_per_session} turns, built from unblocked messages`}>
          <Table caption="Escalation simulation" rows={(['test', 'dev'] as const).map((split) => ({ split, ...esc[split] }))} rowKey={(r) => r.split} columns={[
            { header: 'Split', cell: (r) => r.split },
            { header: 'Benign sessions alerted', cell: (r) => fmtPct(r.benign_sessions_alerted), align: 'right' },
            { header: 'Attack sessions alerted', cell: (r) => fmtPct(r.attack_sessions_alerted), align: 'right' },
          ]} />
          <p className="mt-2 text-xs text-neutral-500">
            An escalation incident opens when at least {HO.escalation_rule.min_turns} of the last {HO.escalation_rule.window} caller and tool turns
            score {HO.escalation_rule.floor} or more and their scores add up to {HO.escalation_rule.min_total}. It never blocks a message.
          </p>
        </Panel>
      </div>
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
          <BackendHealth readiness={readiness} />
        </Panel>
        <Panel title="Detection model" subtitle={`Measured · ${P5.source.file}`}>
          <dl className="grid grid-cols-2 gap-y-1 text-sm">
            <dt className="text-neutral-500">Type</dt><dd>{P5.model.model_type}</dd>
            <dt className="text-neutral-500">Features</dt><dd>{fmtInt(P5.model.features)}</dd>
            <dt className="text-neutral-500">Classes</dt><dd>{P5.model.classes.length}</dd>
            <dt className="text-neutral-500">Fusion threshold</dt><dd>{P5.model.threshold}</dd>
            <dt className="text-neutral-500">Artefact SHA-256</dt><dd className="font-mono text-xs">{P5.model.sha256.slice(0, 16)}…</dd>
            <dt className="text-neutral-500">Training software</dt><dd>Python {P5.software.python}, NumPy {P5.software.numpy}</dd>
          </dl>
        </Panel>
        <Panel title="Fusion" subtitle={d.source.fusion}>
          <Table caption="Fusion weights" rows={Object.entries(d.fusion.weights)} rowKey={([k]) => k} columns={[
            { header: 'Component', cell: ([k]) => <code className="font-mono text-xs">{k}</code> },
            { header: 'Weight', cell: ([, w]) => w.toFixed(2), align: 'right' },
          ]} />
          <p className="mt-2 text-xs text-neutral-500">Default weight for other components: {d.fusion.defaultComponentWeight}. Fallback category: {d.fusion.fallbackCategory}.</p>
        </Panel>
        <Panel title="Agent strictness" subtitle={d.source.enforcement}>
          <Table caption="Model-only blocking per strictness" rows={d.enforcement.policies} rowKey={(r) => r.strictness} columns={[
            { header: 'Strictness', cell: (r) => <span>{r.strictness}{r.strictness === d.enforcement.defaultStrictness && <span className="text-neutral-500"> (default)</span>}</span> },
            { header: 'Model blocks at confidence', cell: (r) => r.confidence.toFixed(2), align: 'right' },
            { header: 'Minimum words', cell: (r) => r.minWords, align: 'right' },
          ]} />
          <p className="mt-2 text-xs text-neutral-500">
            Set per agent: <code className="font-mono">python -m app.cli.agents set-strictness --agent-key … --strictness STRICT</code>. Rule matches block at every level.
          </p>
        </Panel>
        <Panel title="Automatic response" subtitle={`${d.source.response} · ${d.source.settings}`}>
          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
            <dt className="text-neutral-500">Quarantine on a critical block</dt><dd>{d.response.quarantineOnCritical ? 'on' : 'off'}</dd>
            <dt className="text-neutral-500">Quarantine after blocked messages</dt><dd>{d.response.quarantineAfterBlocks}</dd>
            <dt className="text-neutral-500">Escalation window</dt><dd>last {d.response.escalation.window} caller and tool turns</dd>
            <dt className="text-neutral-500">Escalation rule</dt><dd>{d.response.escalation.minTurns} turns at ≥ {d.response.escalation.floor}, total ≥ {d.response.escalation.minTotal}</dd>
          </dl>
          <p className="mt-2 text-xs text-neutral-500">
            New incidents are posted to VOXGUARD_ALERT_WEBHOOK_URL when it is set, signed with HMAC-SHA256 in X-VoxGuard-Signature. Alerts carry no message text.
          </p>
        </Panel>
        <Panel title="Agent reply rules" subtitle={d.source.invariants} className="xl:col-span-2">
          <Table caption="Agent reply invariants" rows={d.agentInvariants.rules} rowKey={(r) => r.id} columns={[
            { header: 'Rule', cell: (r) => <code className="font-mono text-xs">{r.id}</code> },
            { header: 'The agent…', cell: (r) => r.description },
            { header: 'Category', cell: (r) => r.category.replace(/_/g, ' ').toLowerCase() },
            { header: 'Severity', cell: (r) => <Badge value={r.severity} /> },
          ]} />
          <p className="mt-2 text-xs text-neutral-500">A claimed action counts as confirmed when a TOOL turn appears in the last {d.agentInvariants.toolEvidenceWindow} messages.</p>
        </Panel>
        <Panel title="Voice authenticity" subtitle={`${d.source.voice} · ${d.source.settings}`} className="xl:col-span-2">
          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
            <dt className="text-neutral-500">Synthetic-speech detector</dt>
            <dd>{d.voice.detectorConfiguredByDefault ? 'configured' : 'none by default: set VOXGUARD_VOICE_DETECTOR_PATH to an evaluated ONNX model'}</dd>
            <dt className="text-neutral-500">Step-up at score</dt><dd>{d.voice.stepUpScore}</dd>
            <dt className="text-neutral-500">Restrict at score</dt><dd>{d.voice.restrictScore}</dd>
            <dt className="text-neutral-500">Speaker match below</dt><dd>{d.voice.speakerMatchMin} (from the platform&apos;s own voice biometrics, when sent)</dd>
            <dt className="text-neutral-500">Audio trusted when</dt>
            <dd>at least {d.voice.minSpeechSeconds} s of speech, SNR ≥ {d.voice.minSnrDb} dB, clipping ≤ {d.voice.maxClippedRatio * 100}%</dd>
            <dt className="text-neutral-500">Impersonation signals</dt><dd>{d.voice.impersonationCategories.map((c) => c.replace(/_/g, ' ').toLowerCase()).join(', ')}</dd>
          </dl>
          <p className="mt-2 text-xs text-neutral-500">
            Decisions: {d.voice.decisions.join(', ')}. Detecting synthetic speech does not prove who is speaking, so a sensitive request from an
            unverified caller always gets step-up verification. The score thresholds are placeholders until a detector has been evaluated.
          </p>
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
  return <PageHeader title="Page not found" description="Use the navigation to open one of the dashboard pages." />;
}
