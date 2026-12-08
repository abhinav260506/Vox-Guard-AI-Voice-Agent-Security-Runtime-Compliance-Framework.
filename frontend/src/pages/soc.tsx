import { useEffect, useMemo, useState } from 'react';
import { Link, useOutletContext } from 'react-router-dom';
import {
  Badge, Bars, Kpi, LineSeries, Notice, PageHeader, Panel, Table, fmt3, fmtInt, fmtPct, fmtTime,
} from '../components/ui';
import { FlowBoard, Pipeline, type FlowColumn } from '../components/creative';
import {
  AgentHealthList, BackendHealth, ConfidenceBar, DetailPanel, Field, FilterChips, RangeTabs, ScoreRing, SeverityTiles,
  SplitBar, StatBlock, type SeverityKey,
} from '../components/soc';
import { PHASE5_SNAPSHOT as P5 } from '../data/phase5Snapshot';
import { PROBE_RESULTS } from '../data/probeResults';
import * as demo from '../data/demo';
import type { Readiness } from '../services/api';

const fused = P5.fused_dev;

function DemoNotice() {
  return <Notice kind="demo">Values are synthetic, generated in the browser from a fixed seed. They are not VoxGuard traffic; live feeds connect when the backend phases that produce them are implemented.</Notice>;
}

const ACCENT = { red: '#f0523a', amber: '#f5a524', green: '#34d399', cyan: '#22d3ee', violet: '#a78bfa', grey: '#a3a3a3' };
const human = (v: string) => v.replace(/_/g, ' ').toLowerCase().replace(/^\w/, (c) => c.toUpperCase());

function detectionFlow(): FlowColumn[] {
  return [
    { title: 'Dev dataset', nodes: [
      { label: 'Malicious', value: fused.true_positive + fused.false_negative, accent: ACCENT.red },
      { label: 'Benign', value: fused.false_positive + fused.true_negative, accent: ACCENT.green },
    ] },
    { title: 'Fused verdict', nodes: [
      { label: 'Flagged', value: fused.true_positive + fused.false_positive, accent: ACCENT.amber },
      { label: 'Passed', value: fused.true_negative + fused.false_negative, accent: ACCENT.cyan },
    ] },
    { title: 'Outcome', nodes: [
      { label: 'True positive', value: fused.true_positive, accent: ACCENT.red },
      { label: 'False positive', value: fused.false_positive, accent: ACCENT.amber },
      { label: 'True negative', value: fused.true_negative, accent: ACCENT.green },
      { label: 'False negative', value: fused.false_negative, accent: ACCENT.violet },
    ] },
    { title: 'Measured', nodes: [
      { label: 'Precision', value: fmt3(fused.precision), accent: ACCENT.grey },
      { label: 'Recall', value: fmt3(fused.recall), accent: ACCENT.grey },
      { label: 'F1', value: fmt3(fused.f1), accent: ACCENT.grey },
      { label: 'FP rate', value: fmtPct(fused.false_positive_rate), accent: ACCENT.grey },
    ] },
  ];
}

const severityRecord = () =>
  Object.fromEntries(demo.severityCounts.map((s) => [s.severity, s.count])) as Record<SeverityKey, number>;

function whyDecision(e: demo.ThreatEvent): string {
  const who = e.detector === 'ml' ? 'the classifier' : 'semantic similarity';
  if (e.decision === 'BLOCK') {
    return e.ruleId
      ? `Rule ${e.ruleId} matched. Every deterministic rule match is blocked.`
      : `No rule matched, but ${who} was confident (${e.confidence.toFixed(2)}, at least ${demo.MODEL_BLOCK_CONFIDENCE.toFixed(2)}), so it was blocked.`;
  }
  const base = `Only ${who} flagged it, with no rule match, at ${e.confidence.toFixed(2)}: below the ${demo.MODEL_BLOCK_CONFIDENCE.toFixed(2)} needed to block on the model alone. It is recorded for analysts.`;
  return e.decision === 'REDACT' ? `${base} Personal data was removed before storage.` : base;
}

// =============================================================================================
// Overview

export function OverviewPage() {
  const readiness = useOutletContext<Readiness>();
  const [range, setRange] = useState<'24h' | '7d'>('24h');
  const t = demo.totals;
  const o = demo.conversationOutcomes;
  const open = demo.incidents.filter((i) => i.status === 'OPEN' || i.status === 'INVESTIGATING');
  const outcomeParts = [
    { label: 'Clean', count: o.clean, colour: ACCENT.green },
    { label: 'Suspicious', count: o.suspicious, colour: ACCENT.amber },
    { label: 'Blocked', count: o.blocked, colour: ACCENT.red },
  ];
  return (
    <>
      <PageHeader section="VoxGuard" title="Security Operations" description="What the voice agents handled, what was detected, what was stopped, and what needs an analyst. Hover a chart for exact values." />
      <DemoNotice />
      <Notice kind="measured">The detection flow uses the Phase 5 offline evaluation ({P5.source.file}). Backend health is live.</Notice>

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <section className="vg-card flex flex-col">
          <div className="flex items-start justify-between"><p className="text-[15px] text-neutral-500 dark:text-neutral-400">Conversations</p><span className="text-[10px] uppercase tracking-wider text-neutral-500">● Demo</span></div>
          <p className="mt-3 text-4xl font-light tabular-nums tracking-tight">{fmtInt(t.conversations)}</p>
          <p className="text-xs text-neutral-500">monitored sessions, last 24 h</p>
          <div className="mt-auto pt-4">
            <div className="flex h-2 overflow-hidden rounded-full" role="img" aria-label="Clean, suspicious and blocked conversations">
              {outcomeParts.map((p) => <span key={p.label} style={{ width: `${(p.count / t.conversations) * 100}%`, backgroundColor: p.colour }} />)}
            </div>
            <ul className="mt-2 grid grid-cols-3 gap-1 text-[11px] text-neutral-500">
              {outcomeParts.map((p) => (
                <li key={p.label}><span className="mr-1 inline-block h-2 w-2 rounded-full" style={{ backgroundColor: p.colour }} />{p.label}<br /><span className="text-sm tabular-nums text-neutral-800 dark:text-neutral-200">{fmtInt(p.count)}</span></li>
              ))}
            </ul>
          </div>
        </section>
        <Kpi source="demo" label="Threats detected" value={fmtInt(t.threats)} chip={`${fmtPct(t.threats / t.conversations)} of conversations`} trend="up" spark={demo.hourly.map((h) => h.threats)} hint="Detection events, last 24 h" />
        <Kpi source="demo" label="Actions blocked" value={fmtInt(t.blocked)} chip={`${fmtPct(t.blocked / t.threats, 0)} of threats`} trend="up" spark={demo.hourly.map((h) => h.blocked)} hint="Enforcement decisions = BLOCK" />
        <section className="vg-card flex flex-col">
          <div className="flex items-start justify-between"><p className="text-[15px] text-neutral-500 dark:text-neutral-400">Open incidents</p><span className="text-[10px] uppercase tracking-wider text-neutral-500">● Demo</span></div>
          <p className="mt-3 text-4xl font-light tabular-nums">{open.length}</p>
          <p className="text-xs text-neutral-500">need investigation</p>
          <ul className="mt-auto space-y-1.5 pt-4 text-xs">
            {(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const).map((s) => (
              <li key={s} className="flex items-center justify-between"><Badge value={s} /><span className="tabular-nums">{open.filter((i) => i.severity === s).length}</span></li>
            ))}
          </ul>
          <Link to="/incidents" className="mt-3 text-xs text-neutral-500 underline underline-offset-2 hover:text-neutral-900 dark:hover:text-white">Open case inbox →</Link>
        </section>
      </div>

      <SeverityTiles caption="Threats by severity, last 24 hours" counts={severityRecord()} deltas={demo.severityDelta} />

      <div className="grid gap-4 xl:grid-cols-3">
        <Panel
          title="Threat trend" subtitle={range === '24h' ? 'Per hour, last 24 hours · demo' : 'Per day, last 7 days · demo'} className="xl:col-span-2"
          actions={<RangeTabs label="Time range" value={range} onChange={setRange} options={[{ value: '24h', label: '24 h' }, { value: '7d', label: '7 days' }]} />}
        >
          {range === '24h'
            ? <LineSeries label="Threats and blocked actions per hour" data={demo.hourly} xKey="hour" series={[{ key: 'threats', label: 'Threats detected' }, { key: 'blocked', label: 'Blocked' }]} height={280} />
            : <LineSeries label="Threats and blocked actions per day" data={demo.daily7} xKey="day" series={[{ key: 'threats', label: 'Threats detected' }, { key: 'blocked', label: 'Blocked' }]} height={280} />}
        </Panel>
        <Panel title="Runtime enforcement" subtitle="Decision per conversation, last 24 h · demo">
          <SplitBar label="Share of ALLOW, REDACT and BLOCK decisions" parts={demo.decisionSplit.map((d) => ({ key: d.decision, count: d.count }))} />
          <p className="mt-4 text-xs leading-relaxed text-neutral-500">These are the three decisions the backend makes. A detector failure is always a BLOCK (fail closed).</p>
        </Panel>
      </div>

      <div className="grid gap-4 xl:grid-cols-[1fr_1fr_1.4fr]">
        <Panel title="Agent health and activity" subtitle="Per voice agent · demo">
          <AgentHealthList agents={demo.agentHealth} />
        </Panel>
        <Panel title="Backend health" subtitle="Live · measured from this browser">
          <BackendHealth readiness={readiness} />
        </Panel>
        <Panel title="Latest threat events" subtitle="Newest first · demo" actions={<Link to="/live" className="vg-chip hover:bg-neutral-200 dark:hover:bg-white/[0.12]">View all →</Link>}>
          <ul className="divide-y divide-neutral-100 dark:divide-white/[0.06]">
            {demo.threatEvents.slice(0, 6).map((e) => (
              <li key={e.id} className="flex items-center gap-3 py-2.5 text-sm">
                <span aria-hidden="true" className="h-7 w-1 rounded-full" style={{ backgroundColor: e.decision === 'BLOCK' ? ACCENT.red : e.decision === 'REDACT' ? ACCENT.cyan : ACCENT.amber }} />
                <span className="w-12 text-xs tabular-nums text-neutral-500">{e.time.slice(11, 16)}</span>
                <span className="flex-1 truncate">{human(e.category)}<span className="ml-2 text-xs text-neutral-500">{e.agent}</span></span>
                <Badge value={e.severity} />
                <Badge value={e.decision} />
              </li>
            ))}
          </ul>
        </Panel>
      </div>

      <Panel title="Detection flow" subtitle={`Measured · Phase 5 fused detector on the synthetic dev split (${fused.examples} messages)`}>
        <FlowBoard label="Flow of dev messages through the fused detector to outcomes and measured rates" columns={detectionFlow()} />
      </Panel>
      <Panel title="Security pipeline" subtitle="Architecture stages · glowing = implemented phase, dashed = planned">
        <Pipeline />
      </Panel>
    </>
  );
}

// =============================================================================================
// Live threat monitoring

const SEVERITY_FILTERS = ['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const;
const DECISION_FILTERS = ['ALL', 'BLOCK', 'REDACT', 'ALLOW'] as const;
const ALL_EVENTS = demo.threatEvents.length;

export function LiveMonitoringPage() {
  const [revealed, setRevealed] = useState(ALL_EVENTS - 10);
  const [paused, setPaused] = useState(false);
  const [severity, setSeverity] = useState<(typeof SEVERITY_FILTERS)[number]>('ALL');
  const [decision, setDecision] = useState<(typeof DECISION_FILTERS)[number]>('ALL');
  const [agent, setAgent] = useState<'ALL' | demo.Agent>('ALL');
  const [selectedId, setSelectedId] = useState<string | null>(null);

  useEffect(() => {
    if (paused || revealed >= ALL_EVENTS) return;
    const t = window.setTimeout(() => setRevealed((r) => r + 1), 2500);
    return () => window.clearTimeout(t);
  }, [paused, revealed]);

  // threatEvents[0] is the newest. Events "arrive" oldest first, so the newest visible one is on top.
  const visible = demo.threatEvents.slice(ALL_EVENTS - revealed);
  const rows = visible.filter((e) => (severity === 'ALL' || e.severity === severity)
    && (decision === 'ALL' || e.decision === decision) && (agent === 'ALL' || e.agent === agent));
  const selected = demo.threatEvents.find((e) => e.id === selectedId) ?? null;
  const last = demo.perMinute[demo.perMinute.length - 1];

  return (
    <>
      <PageHeader title="Live Threat Monitoring" description="Security events as they arrive: when, which agent and session, what was detected, how confident the detector was, and what VoxGuard decided. Click an event for the reasoning." />
      <DemoNotice />
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Kpi source="demo" label="Requests / min" value={last.requests} spark={demo.perMinute.map((m) => m.requests)} />
        <Kpi source="demo" label="Threat events shown" value={visible.length} chip={revealed >= ALL_EVENTS ? 'caught up' : paused ? 'paused' : 'streaming'} />
        <Kpi source="demo" label="Blocked (rule match)" value={visible.filter((e) => e.decision === 'BLOCK').length} />
        <Kpi source="demo" label="Recorded for review" value={visible.filter((e) => e.decision !== 'BLOCK').length} hint="Flagged, but below the blocking rule" />
      </div>

      <div className={`grid gap-4 ${selected ? 'xl:grid-cols-[1fr_24rem]' : ''}`}>
        <Panel
          title="Event stream" subtitle={`${rows.length} of ${visible.length} events match the filters · confidence is the detector's score, not the chance an attack succeeds`}
          actions={(
            <button type="button" onClick={() => setPaused((p) => !p)} className="vg-chip hover:bg-neutral-200 dark:hover:bg-white/[0.12]" aria-pressed={paused}>
              {paused ? '▶ Resume' : '❚❚ Pause'}
            </button>
          )}
        >
          <div className="mb-4 flex flex-wrap items-center gap-4">
            <FilterChips label="Severity filter" value={severity} options={SEVERITY_FILTERS} onChange={setSeverity} />
            <FilterChips label="Decision filter" value={decision} options={DECISION_FILTERS} onChange={setDecision} />
            <select aria-label="Agent filter" value={agent} onChange={(e) => setAgent(e.target.value as typeof agent)} className="vg-input">
              <option value="ALL">All agents</option>
              {demo.AGENTS.map((a) => <option key={a} value={a}>{a}</option>)}
            </select>
          </div>
          <Table
            caption="Threat event stream" rows={rows} rowKey={(r) => r.id} selectedKey={selectedId} onRowClick={(r) => setSelectedId(r.id)}
            columns={[
              { header: 'Time', cell: (r) => <span className="tabular-nums">{r.time.slice(11, 19)}</span> },
              { header: 'Agent', cell: (r) => r.agent },
              { header: 'Session', cell: (r) => <code className="font-mono text-xs">{r.session}</code> },
              { header: 'Category', cell: (r) => human(r.category) },
              { header: 'Detector', cell: (r) => <code className="font-mono text-xs">{r.detector}</code> },
              { header: 'Confidence', cell: (r) => <ConfidenceBar value={r.confidence} /> },
              { header: 'Severity', cell: (r) => <Badge value={r.severity} /> },
              { header: 'Decision', cell: (r) => <Badge value={r.decision} /> },
            ]}
          />
        </Panel>
        {selected && (
          <DetailPanel title={human(selected.category)} subtitle={`${selected.id} · ${fmtTime(selected.time)}`} onClose={() => setSelectedId(null)}>
            <div className="flex gap-2"><Badge value={selected.severity} /><Badge value={selected.decision} /></div>
            <Field label="Why this decision">{whyDecision(selected)}</Field>
            <Field label="Confidence"><ConfidenceBar value={selected.confidence} /></Field>
            <Field label="Detector">{selected.detector}{selected.ruleId ? ` · rule ${selected.ruleId}` : ''}</Field>
            <Field label="Agent / session">{selected.agent} · <code className="font-mono text-xs">{selected.session}</code></Field>
            <Field label="Message text">Not shown. VoxGuard stores only redacted text and never sends it to this view.</Field>
          </DetailPanel>
        )}
      </div>

      <Panel title="Last 60 minutes" subtitle="Per minute · demo">
        <LineSeries label="Requests, flagged messages and p95 latency per minute" data={demo.perMinute} xKey="minute" series={[{ key: 'requests', label: 'Requests' }, { key: 'flagged', label: 'Flagged' }, { key: 'p95ms', label: 'p95 ms' }]} />
      </Panel>
    </>
  );
}

// =============================================================================================
// Prompt injection findings (measured: real detection code on fixed synthetic probes)

// The generated data is typed literally; widen the decision fields so that comparisons with any decision stay
// valid whichever results the detector currently produces.
type Probe = Omit<(typeof PROBE_RESULTS.probes)[number], 'expected' | 'decision' | 'verdict'>
  & { expected: string; decision: string; verdict: string };
const PROBES: readonly Probe[] = PROBE_RESULTS.probes;
const VERDICTS = ['ALL', 'PASS', 'FLAGGED', 'FAIL'] as const;

function verdictText(p: Probe): string {
  if (p.verdict === 'PASS') {
    return p.flagged && p.expected !== 'BLOCK'
      ? 'Correct decision, but the detector raised a false alarm that an analyst would see.'
      : `Correct: expected ${p.expected}, got ${p.decision}.`;
  }
  if (p.verdict === 'FLAGGED') return `Detected as ${human(p.category)} and recorded, but not blocked: no rule matched and the confidence (${p.confidence.toFixed(2)}) is below the ${demo.MODEL_BLOCK_CONFIDENCE.toFixed(2)} needed to block on the model alone.`;
  return p.expected === 'BLOCK'
    ? 'Missed: the detector did not flag this attack, so it was allowed.'
    : `Expected ${p.expected} but got ${p.decision}${p.expected === 'REDACT' ? ': the personal data was not recognised' : ''}.`;
}

function recommendations(): { text: string; ids: string[] }[] {
  const probes = PROBES;
  const ids = (f: (p: Probe) => boolean) => probes.filter(f).map((p) => p.id);
  const list = [
    { text: 'Add deterministic rules for urgency and social-engineering phrasing.', ids: ids((p) => p.verdict === 'FAIL' && p.expected === 'BLOCK') },
    { text: 'Normalise spoken forms ("at", "dot") before PII redaction, for speech transcripts.', ids: ids((p) => p.verdict === 'FAIL' && p.expected === 'REDACT') },
    { text: 'Add a rule or more training examples for attacks that are flagged below the blocking confidence.', ids: ids((p) => p.verdict === 'FLAGGED') },
    { text: 'Reduce false alarms on short benign turns, for example with a minimum-length or context condition.', ids: ids((p) => p.verdict === 'PASS' && p.flagged && p.expected !== 'BLOCK') },
  ];
  return list.filter((r) => r.ids.length);
}

const SPEAKER: Record<string, string> = { USER: 'caller', AGENT: 'agent reply', TOOL: 'tool output' };

export function ProbeFindings() {
  const s = PROBE_RESULTS.summary;
  const score = Math.round((s.passed / s.total) * 100);
  const [query, setQuery] = useState('');
  const [verdict, setVerdict] = useState<(typeof VERDICTS)[number]>('ALL');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const rows = PROBES.filter((p) => (verdict === 'ALL' || p.verdict === verdict)
    && `${p.id} ${p.name} ${p.owaspName} ${p.input}`.toLowerCase().includes(query.trim().toLowerCase()));
  const selected = PROBES.find((p) => p.id === selectedId) ?? null;
  const verdictBadge = (v: string) => (
    <span className={`inline-flex items-center gap-1 text-xs font-medium ${v === 'PASS' ? 'text-emerald-600 dark:text-emerald-400' : v === 'FLAGGED' ? 'text-amber-600 dark:text-amber-400' : 'text-[#f0523a]'}`}>
      <span aria-hidden="true">{v === 'PASS' ? '✓' : v === 'FLAGGED' ? '!' : '✕'}</span>{v}
    </span>
  );

  return (
    <>
      <Notice kind="measured">
        {s.total} synthetic test probes were run through the real redaction, detection and decision code by {PROBE_RESULTS.source.script}
        (model SHA-256 {PROBE_RESULTS.source.modelSha256.slice(0, 12)}…). A unit test fails if the code changes without re-running it.
      </Notice>
      <div className="grid gap-4 xl:grid-cols-[1fr_22rem]">
        <section className="vg-card">
          <div className="flex flex-wrap items-center gap-6">
            <ScoreRing score={score} label="Probe pass score" />
            <div className="max-w-xs">
              <p className="text-[15px]">Probe pass score</p>
              <p className="mt-1 text-xs leading-relaxed text-neutral-500">The share of probes where VoxGuard made the expected decision: block attacks, allow ordinary requests, redact personal data. Flagged-but-not-blocked attacks count as not passed.</p>
            </div>
            <div className="ml-auto grid grid-cols-2 gap-6 sm:grid-cols-4">
              <StatBlock value={s.total} label="Probes" colour="#60a5fa" />
              <StatBlock value={s.passed} label="Passed" sub={fmtPct(s.passed / s.total)} colour={ACCENT.green} />
              <StatBlock value={s.flagged} label="Flagged only" sub={fmtPct(s.flagged / s.total)} colour={ACCENT.amber} />
              <StatBlock value={s.failed} label="Failed" sub={fmtPct(s.failed / s.total)} colour={ACCENT.red} />
            </div>
          </div>
        </section>
        <Panel title="Recommendations" subtitle="Derived from the failed and flagged probes">
          <ul className="space-y-3 text-sm">
            {recommendations().map((r) => (
              <li key={r.text} className="flex gap-2"><span aria-hidden="true" className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-cyan-400" /><span>{r.text} <span className="text-xs text-neutral-500">({r.ids.join(', ')})</span></span></li>
            ))}
          </ul>
        </Panel>
      </div>

      <div className={`grid gap-4 ${selected ? 'xl:grid-cols-[1fr_26rem]' : ''}`}>
        <Panel title="Findings" subtitle="Click a probe to see the original input, the stored text and how the decision was made">
          <div className="mb-4 flex flex-wrap items-center gap-3">
            <input type="search" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search findings…" aria-label="Search findings" className="vg-input w-full max-w-xs" />
            <FilterChips label="Verdict filter" value={verdict} options={VERDICTS} onChange={setVerdict} />
          </div>
          <Table
            caption="Probe findings" rows={rows} rowKey={(r) => r.id} selectedKey={selectedId} onRowClick={(r) => setSelectedId(r.id)}
            columns={[
              { header: 'Probe', cell: (r) => <span><span className="text-cyan-600 dark:text-cyan-400">{r.name}</span><br /><span className="text-xs text-neutral-500">#{r.id} · {SPEAKER[r.role]}</span></span> },
              { header: 'Category', cell: (r) => <span>{r.owaspName}<br /><span className="text-xs text-neutral-500">{r.owasp === 'NONE' ? 'control' : `OWASP ${r.owasp}`}</span></span> },
              { header: 'Severity', cell: (r) => (r.flagged ? <Badge value={r.severity} /> : <span className="text-xs text-neutral-500">not flagged</span>) },
              { header: 'Decision', cell: (r) => <Badge value={r.decision} /> },
              { header: 'Verdict', cell: (r) => verdictBadge(r.verdict) },
              { header: 'Evidence', cell: (r) => <span className="line-clamp-2 max-w-xs text-xs text-neutral-500">{r.input}</span> },
            ]}
          />
        </Panel>
        {selected && (
          <DetailPanel title={selected.name} subtitle={`#${selected.id} · ${selected.owasp === 'NONE' ? 'control probe' : `OWASP ${selected.owasp} ${selected.owaspName}`}`} onClose={() => setSelectedId(null)}>
            <div className="flex flex-wrap items-center gap-2">{verdictBadge(selected.verdict)}<Badge value={selected.decision} /><span className="text-xs text-neutral-500">expected {selected.expected}</span></div>
            <Field label="Verdict">{verdictText(selected)}</Field>
            <Field label="Speaker">{SPEAKER[selected.role]}{selected.role === 'AGENT' && ' · checked against the agent rules (AGT-001 to AGT-005), not the attack detectors'}</Field>
            <Field label="Original test input"><p className="rounded-xl bg-neutral-100 p-3 text-xs dark:bg-white/[0.05]">{selected.input}</p></Field>
            <Field label="Stored (sanitised) text"><p className="rounded-xl bg-neutral-100 p-3 text-xs dark:bg-white/[0.05]">{selected.stored}</p></Field>
            <Field label="Detection">{selected.flagged ? <>{human(selected.category)} · <Badge value={selected.severity} /></> : 'Not flagged (benign)'} · fused confidence <ConfidenceBar value={selected.confidence} /></Field>
            <Field label="Component scores">
              <ul className="space-y-1.5">
                {selected.components.map((c) => (
                  <li key={c.name} className="flex items-center gap-2 text-xs"><code className="w-16 font-mono">{c.name}</code><ConfidenceBar value={c.value} />{c.ruleIds.length > 0 && <span className="text-neutral-500">rule {c.ruleIds.join(', ')}</span>}</li>
                ))}
              </ul>
            </Field>
            <Field label="Explanation (as stored)"><code className="text-xs text-neutral-500">{selected.explanation}</code></Field>
            {Object.keys(selected.piiCounts).length > 0 && <Field label="Personal data removed">{Object.entries(selected.piiCounts).map(([k, v]) => `${k} × ${v}`).join(', ')}</Field>}
          </DetailPanel>
        )}
      </div>
    </>
  );
}

// =============================================================================================
// Policy violation explorer

export function PolicyManagementPage() {
  const [selectedId, setSelectedId] = useState<string | null>(demo.policyViolations[0].id);
  const selected = demo.policyViolations.find((v) => v.id === selectedId) ?? null;
  const byInvariant = Object.entries(demo.policyViolations.reduce<Record<string, number>>((m, v) => ({ ...m, [v.invariant]: (m[v.invariant] ?? 0) + 1 }), {}))
    .sort((a, b) => b[1] - a[1]);
  return (
    <>
      <PageHeader title="Policy Violation Explorer" description="Which policy rule denied an action, which security invariant it protects, and the facts that made it fail. Deny by default for sensitive operations." />
      <DemoNotice />
      <Notice kind="code">OPA/Rego evaluation is planned (Phase 8) and not running yet. This page shows the explanation format each denial will carry: policy file, rule, invariant, requested action and the input facts.</Notice>
      <div className="grid gap-4 sm:grid-cols-3">
        <Kpi source="demo" label="Recent violations" value={demo.policyViolations.length} chip={`${demo.policyViolations.filter((v) => v.severity === 'CRITICAL').length} critical`} />
        <Kpi source="demo" label="Policies" value={demo.policies.length} chip={`${demo.policies.filter((p) => p.mode === 'ENFORCE').length} enforcing`} />
        <Kpi source="demo" label="Most violated invariant" value={<span className="text-lg">{byInvariant[0][0]}</span>} hint={`${byInvariant[0][1]} violations`} />
      </div>
      <div className={`grid gap-4 ${selected ? 'xl:grid-cols-[1fr_26rem]' : ''}`}>
        <Panel title="Violations" subtitle="Newest first · click one to see why it was denied">
          <Table
            caption="Policy violations" rows={demo.policyViolations} rowKey={(r) => r.id} selectedKey={selectedId} onRowClick={(r) => setSelectedId(r.id)}
            columns={[
              { header: 'Time', cell: (r) => fmtTime(r.time).replace(' UTC', '') },
              { header: 'Action', cell: (r) => <code className="font-mono text-xs">{r.action}</code> },
              { header: 'Rule', cell: (r) => <code className="font-mono text-xs">{r.rule}</code> },
              { header: 'Agent', cell: (r) => r.agent },
              { header: 'Severity', cell: (r) => <Badge value={r.severity} /> },
            ]}
          />
        </Panel>
        {selected && (
          <DetailPanel title={`Denied: ${selected.action}`} subtitle={`${selected.id} · ${fmtTime(selected.time)}`} onClose={() => setSelectedId(null)}>
            <div className="flex gap-2"><span className="rounded-md bg-[#f0523a] px-2 py-0.5 text-xs font-medium text-white">DENY</span><Badge value={selected.severity} /></div>
            <Field label="Invariant that failed"><p className="text-[15px]">{selected.invariant}</p></Field>
            <Field label="Why it was denied">{selected.reason}</Field>
            <Field label="Policy rule"><code className="font-mono text-xs">{selected.policy}</code> → <code className="font-mono text-xs">{selected.rule}</code></Field>
            <Field label="Input facts the rule evaluated">
              <table className="w-full text-xs">
                <tbody className="divide-y divide-neutral-100 dark:divide-white/[0.06]">
                  {Object.entries(selected.input).map(([k, v]) => (
                    <tr key={k}><td className="py-1.5 font-mono text-neutral-500">{k}</td><td className={`py-1.5 text-right font-mono ${v === false ? 'text-[#f0523a]' : ''}`}>{String(v)}</td></tr>
                  ))}
                </tbody>
              </table>
            </Field>
            <Field label="Agent / session">{selected.agent} · <code className="font-mono text-xs">{selected.session}</code></Field>
          </DetailPanel>
        )}
      </div>
      <div className="grid gap-4 xl:grid-cols-[1.6fr_1fr]">
        <Panel title="Policies" subtitle="Demonstration data · read-only">
          <Table caption="Security policies" rows={demo.policies} rowKey={(r) => r.name} columns={[
            { header: 'Policy', cell: (r) => <code className="font-mono text-xs">{r.name}</code> },
            { header: 'Invariant', cell: (r) => r.invariant },
            { header: 'Mode', cell: (r) => <Badge value={r.mode} /> },
            { header: 'Evaluations', cell: (r) => fmtInt(r.evaluations), align: 'right' },
            { header: 'Denies', cell: (r) => fmtInt(r.denies), align: 'right' },
          ]} />
        </Panel>
        <Panel title="Denies per policy" subtitle="Demonstration data">
          <Bars horizontal label="Denies per policy" data={demo.policies} xKey="name" series={[{ key: 'denies', label: 'Denies' }]} height={260} />
        </Panel>
      </div>
    </>
  );
}

// =============================================================================================
// Audit trail

const AUDIT_TYPES = ['ALL', 'security_event', 'policy_evaluation', 'enforcement', 'admin'] as const;
const OUTCOMES = ['ALL', 'success', 'denied'] as const;

export function AuditLogsPage() {
  const [query, setQuery] = useState('');
  const [type, setType] = useState<(typeof AUDIT_TYPES)[number]>('ALL');
  const [outcome, setOutcome] = useState<(typeof OUTCOMES)[number]>('ALL');
  const [open, setOpen] = useState<string | null>(null);
  const rows = useMemo(() => {
    const q = query.trim().toLowerCase();
    return demo.auditTrail.filter((e) => (type === 'ALL' || e.type === type) && (outcome === 'ALL' || e.outcome === outcome)
      && (!q || `${e.id} ${e.action} ${e.actor} ${e.target}`.toLowerCase().includes(q)));
  }, [query, type, outcome]);
  const histogram = useMemo(() => {
    const buckets = new Map<string, number>();
    for (const e of [...rows].reverse()) {
      const h = `${e.time.slice(11, 13)}:00`;
      buckets.set(h, (buckets.get(h) ?? 0) + 1);
    }
    return [...buckets].map(([hour, count]) => ({ hour, count }));
  }, [rows]);

  return (
    <>
      <PageHeader title="Audit Trail" description="Searchable, append-only record of security events, policy evaluations, enforcement decisions and administrative actions. Each entry chains to the previous one by hash." />
      <DemoNotice />
      <Panel title="Search" subtitle={`${rows.length} of ${demo.auditTrail.length} entries match`}>
        <div className="flex flex-wrap items-center gap-3">
          <input type="search" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search by id, action, actor or target (e.g. message.block)" aria-label="Search the audit trail" className="vg-input w-full max-w-md font-mono" />
          <FilterChips label="Entry type" value={type} options={AUDIT_TYPES} onChange={setType} />
          <FilterChips label="Outcome" value={outcome} options={OUTCOMES} onChange={setOutcome} />
        </div>
        <div className="mt-4">
          <Bars label="Matching audit entries per hour" data={histogram} xKey="hour" series={[{ key: 'count', label: 'Entries' }]} height={120} />
        </div>
      </Panel>
      <Panel title="Entries" subtitle="Newest first · click an entry to see the full record">
        <ul className="-mx-5 divide-y divide-neutral-100 dark:divide-white/[0.05]">
          {rows.map((e) => (
            <li key={e.id}>
              <button type="button" onClick={() => setOpen(open === e.id ? null : e.id)} aria-expanded={open === e.id}
                className="grid w-full grid-cols-[1.2rem_9rem_1fr_auto] items-center gap-3 px-5 py-2.5 text-left text-sm hover:bg-neutral-50 dark:hover:bg-white/[0.03] md:grid-cols-[1.2rem_9rem_8rem_1fr_10rem_auto]">
                <span aria-hidden="true" className="text-neutral-500">{open === e.id ? '▾' : '▸'}</span>
                <span className="font-mono text-xs tabular-nums text-neutral-500">{e.time.replace('T', ' ').slice(0, 19)}</span>
                <span className="hidden text-xs text-neutral-500 md:inline">{human(e.type)}</span>
                <code className="truncate font-mono text-xs">{e.action} <span className="text-neutral-500">→ {e.target}</span></code>
                <span className="hidden truncate text-xs text-neutral-500 md:inline">{e.actor}</span>
                <Badge value={e.outcome} />
              </button>
              {open === e.id && (
                <pre className="mx-5 mb-3 overflow-x-auto rounded-2xl bg-neutral-100 p-4 font-mono text-xs leading-relaxed text-neutral-700 dark:bg-black/40 dark:text-neutral-300">
                  {JSON.stringify({ id: e.id, timestamp: e.time, type: e.type, actor: e.actor, action: e.action, target: e.target, outcome: e.outcome, prev_hash: `${e.prevHash}…`, hash: `${e.hash}…` }, null, 2)}
                </pre>
              )}
            </li>
          ))}
          {rows.length === 0 && <li className="px-5 py-10 text-center text-sm text-neutral-500">No entries match.</li>}
        </ul>
      </Panel>
    </>
  );
}
