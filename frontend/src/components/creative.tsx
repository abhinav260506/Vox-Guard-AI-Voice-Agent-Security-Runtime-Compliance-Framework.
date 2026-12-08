import { useEffect, useState } from 'react';
import { PolarAngleAxis, RadialBar, RadialBarChart, ResponsiveContainer } from 'recharts';
import { Badge, fmtTime } from './ui';
import * as demo from '../data/demo';

// Stages from the VoxGuard architecture. "built" reflects implemented phases in docs/implementation_plan.md.
const STAGES = [
  { name: 'Voice input', detail: 'Audio / text', state: 'built' },
  { name: 'Speech-to-text', detail: 'Whisper', state: 'planned' },
  { name: 'Ingestion', detail: 'Sessions API', state: 'built' },
  { name: 'Threat detection', detail: 'Rules + ML + semantic', state: 'built' },
  { name: 'PII detection', detail: 'Presidio', state: 'planned' },
  { name: 'Invariants', detail: 'OPA / Rego', state: 'planned' },
  { name: 'Risk scoring', detail: 'Explainable', state: 'planned' },
  { name: 'Enforcement', detail: 'Allow / block', state: 'planned' },
  { name: 'Audit + SIEM', detail: 'Tamper-evident', state: 'planned' },
] as const;

export function Pipeline() {
  return (
    <ol className="flex gap-0 overflow-x-auto pb-1" aria-label="VoxGuard processing pipeline">
      {STAGES.map((s, i) => (
        <li key={s.name} className="flex items-center">
          <div className={`min-w-[9rem] rounded-2xl border px-3 py-2.5 ${s.state === 'built'
            ? 'border-neutral-300 bg-white dark:border-white/15 dark:bg-white/[0.06]'
            : 'border-dashed border-neutral-300 dark:border-white/10'}`}>
            <p className="flex items-center gap-1.5 text-xs">
              <span className={`h-1.5 w-1.5 rounded-full ${s.state === 'built' ? 'bg-emerald-400 shadow-[0_0_8px_2px_rgba(52,211,153,0.45)]' : 'bg-neutral-500'}`} />
              {s.name}
            </p>
            <p className="mt-0.5 text-[11px] text-neutral-500">{s.detail}</p>
          </div>
          {i < STAGES.length - 1 && <span aria-hidden="true" className="h-px w-5 bg-neutral-300 dark:bg-white/15" />}
        </li>
      ))}
    </ol>
  );
}

export function Gauge({ value, label, sub }: { value: number; label: string; sub: string }) {
  const pct = Math.round(value * 1000) / 10;
  return (
    <div className="relative text-neutral-900 dark:text-neutral-100" role="img" aria-label={`${label}: ${pct}%`}>
      <ResponsiveContainer width="100%" height={210}>
        <RadialBarChart innerRadius="76%" outerRadius="100%" data={[{ v: pct }]} startAngle={90} endAngle={-270}>
          <defs>
            <linearGradient id="gaugeGrad" x1="0" y1="0" x2="1" y2="1">
              <stop offset="0%" stopColor="currentColor" stopOpacity={1} />
              <stop offset="100%" stopColor="currentColor" stopOpacity={0.25} />
            </linearGradient>
          </defs>
          <PolarAngleAxis type="number" domain={[0, 100]} tick={false} />
          <RadialBar dataKey="v" cornerRadius={12} fill="url(#gaugeGrad)" background={{ fill: 'rgba(128,128,128,0.12)' }} />
        </RadialBarChart>
      </ResponsiveContainer>
      <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
        <p className="text-4xl font-light tabular-nums">{pct}</p>
        <p className="text-xs">{label} %</p>
      </div>
      <p className="mt-2 text-center text-xs text-neutral-500">{sub}</p>
    </div>
  );
}

export function LiveTicker() {
  const [offset, setOffset] = useState(0);
  useEffect(() => {
    const t = window.setInterval(() => setOffset((o) => (o + 1) % demo.decisions.length), 2000);
    return () => window.clearInterval(t);
  }, []);
  const rows = Array.from({ length: 6 }, (_, i) => demo.decisions[(offset + i) % demo.decisions.length]);
  return (
    <ul className="space-y-2" aria-live="off">
      {rows.map((r, i) => (
        <li key={`${r.id}-${offset}`} className={`flex items-center justify-between gap-3 rounded-2xl border px-4 py-2.5 text-sm transition-all ${i === 0
          ? 'border-neutral-300 bg-neutral-50 dark:border-white/15 dark:bg-white/[0.06]'
          : 'border-neutral-200 dark:border-white/[0.05]'}`}>
          <span className="flex items-center gap-3">
            <span className={`h-6 w-1 rounded-full ${r.decision === 'BLOCK' ? 'bg-[#f0523a]' : r.decision === 'REVIEW' ? 'bg-[#f5a524]' : 'bg-emerald-400'}`} />
            <code className="font-mono text-xs">{r.session}</code>
            <span className="hidden text-neutral-500 sm:inline">{r.agent}</span>
          </span>
          <span className="flex items-center gap-3">
            <span className="text-xs tabular-nums text-neutral-500">score {r.score.toFixed(2)}</span>
            <Badge value={r.decision} />
          </span>
        </li>
      ))}
    </ul>
  );
}

// ---------------------------------------------------------------------------------------------
// Flow board: columns of counted nodes joined by bracket connectors (after the "Investigations
// Flow" reference). Each node carries a coloured accent bar.

export interface FlowNode { label: string; value: number | string; accent: string }
export interface FlowColumn { title: string; nodes: FlowNode[] }

export function FlowBoard({ columns, label }: { columns: FlowColumn[]; label: string }) {
  return (
    <div className="overflow-x-auto" role="figure" aria-label={label}>
      <div className="grid min-w-[60rem] gap-0" style={{ gridTemplateColumns: `repeat(${columns.length}, minmax(0, 1fr))` }}>
        {columns.map((col, ci) => (
          <div key={col.title} className={ci === 0 ? 'pr-0' : 'pl-8'}>
            <p className="mb-4 text-center text-xs text-neutral-500">{col.title}</p>
          </div>
        ))}
        {columns.map((col, ci) => (
          <div key={`${col.title}-nodes`} className={`flex flex-col justify-center ${ci === 0 ? '' : 'pl-8'}`}>
            <div className="relative flex flex-col gap-3">
            {ci > 0 && col.nodes.length > 1 && (
              <span aria-hidden="true" className="absolute bottom-7 -left-4 top-7 w-px bg-neutral-300 dark:bg-white/15" />
            )}
            {col.nodes.map((n) => (
              <div
                key={n.label}
                className={`relative flex h-14 items-center gap-3 rounded-2xl border border-neutral-200 bg-white px-3 dark:border-white/[0.07] dark:bg-white/[0.04] ${ci > 0 ? 'before:absolute before:-left-4 before:top-1/2 before:h-px before:w-4 before:bg-neutral-300 dark:before:bg-white/15' : ''} ${ci < columns.length - 1 ? 'after:absolute after:-right-4 after:top-1/2 after:h-px after:w-4 after:bg-neutral-300 dark:after:bg-white/15' : ''}`}
              >
                <span aria-hidden="true" className="h-7 w-[3px] shrink-0 rounded-full" style={{ backgroundColor: n.accent }} />
                <span className="flex-1 truncate text-[13px] text-neutral-600 dark:text-neutral-300">{n.label}</span>
                <span className="text-base font-medium tabular-nums">{n.value}</span>
              </div>
            ))}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------------------------
// Case board: kanban of incidents with a detail pane (after the "Case Management" reference).

type Incident = (typeof demo.incidents)[number];
const LANES = [
  { key: 'open', title: 'Open', statuses: ['OPEN'], ring: 'border-[#f0523a]', glow: 'from-[#f0523a]/25' },
  { key: 'progress', title: 'In progress', statuses: ['INVESTIGATING'], ring: 'border-[#f5a524]', glow: 'from-emerald-500/25' },
  { key: 'done', title: 'Done', statuses: ['RESOLVED', 'FALSE_POSITIVE'], ring: 'border-neutral-400', glow: 'from-neutral-400/10' },
] as const;

const initials = (owner: string) => (owner === 'Unassigned' ? '—' : owner.split(/[\s-]+/).map((w) => w[0]).join('').slice(0, 2).toUpperCase());
const caseTitle = (c: Incident) => `${c.category.replace(/_/g, ' ').toLowerCase().replace(/^\w/, (x) => x.toUpperCase())} on ${c.agent}`;
const seq = (c: Incident) => Number(c.id.slice(-4));
const lastOpened = Math.max(...demo.incidents.map((c) => Date.parse(c.opened)));
const ageHours = (c: Incident) => Math.max(1, Math.round((lastOpened - Date.parse(c.opened)) / 3_600_000) + 1);

function LaneIcon({ ring, half }: { ring: string; half?: boolean }) {
  return (
    <span aria-hidden="true" className={`relative grid h-5 w-5 place-items-center rounded-full border-2 ${ring}`}>
      {half && <span className="absolute inset-0.5 rounded-full bg-[conic-gradient(currentColor_0_50%,transparent_50%)] text-[#f5a524]" />}
    </span>
  );
}

function CaseCard({ c, lane, selected, onSelect }: {
  c: Incident; lane: (typeof LANES)[number]; selected: boolean; onSelect: () => void;
}) {
  const done = lane.key === 'done';
  const steps = done ? 3 : (seq(c) % 3);
  return (
    <button
      type="button"
      onClick={onSelect}
      aria-pressed={selected}
      className={`group relative w-full overflow-hidden rounded-3xl border p-4 text-left transition ${selected
        ? 'border-neutral-400 dark:border-white/30'
        : 'border-neutral-200 hover:border-neutral-300 dark:border-white/[0.07] dark:hover:border-white/20'} bg-white dark:bg-white/[0.04]`}
    >
      <span aria-hidden="true" className={`pointer-events-none absolute inset-x-0 bottom-0 h-24 bg-gradient-to-t ${c.severity === 'CRITICAL' ? 'from-[#f0523a]/30' : lane.glow} to-transparent`} />
      <span className="relative flex items-center gap-2">
        <Badge value={c.severity} />
        <span className="flex-1 truncate text-xs text-neutral-500">{c.id}</span>
        <span className="grid h-6 w-6 place-items-center rounded-full bg-fuchsia-300 text-[10px] font-semibold text-fuchsia-950">{initials(c.owner)}</span>
      </span>
      <span className="relative mt-3 flex items-start gap-2">
        <span className="mt-0.5"><LaneIcon ring={lane.ring} half={lane.key === 'progress'} /></span>
        <span className="text-[15px] font-medium leading-snug">{caseTitle(c)}</span>
      </span>
      <span className="relative mt-3 flex flex-wrap items-center gap-2">
        <span aria-hidden="true" className="text-neutral-500">⌂</span>
        <span className="rounded-lg bg-neutral-100 px-2 py-0.5 text-xs text-neutral-600 dark:bg-white/[0.07] dark:text-neutral-300">{c.category.split('_')[0].toLowerCase()}</span>
        <span className="rounded-lg bg-neutral-100 px-2 py-0.5 text-xs text-neutral-600 dark:bg-white/[0.07] dark:text-neutral-300">{c.agent}</span>
      </span>
      <span className="relative mt-4 flex items-center gap-3 text-xs text-neutral-500">
        <span className="grid h-7 w-7 place-items-center rounded-full bg-neutral-100 dark:bg-white/[0.08]" aria-hidden="true">⚑</span>
        <span className="tabular-nums">{ageHours(c)}h · {done ? '0h' : `${(seq(c) % 5) + 1}h`} · 2d</span>
        <span className="ml-auto grid h-7 w-7 place-items-center rounded-full bg-neutral-100 dark:bg-white/[0.08]" aria-hidden="true">✓</span>
        <span className="tabular-nums">{steps}/3</span>
      </span>
    </button>
  );
}

// Analyst actions change the case only in this page's memory (demonstration): nothing is sent or stored.
const ACTIONS: readonly { label: string; status: demo.IncidentStatus; event: string }[] = [
  { label: 'Start investigation', status: 'INVESTIGATING', event: 'Investigation started' },
  { label: 'Resolve', status: 'RESOLVED', event: 'Resolved by analyst' },
  { label: 'Mark false positive', status: 'FALSE_POSITIVE', event: 'Marked false positive' },
  { label: 'Reopen', status: 'OPEN', event: 'Reopened' },
];

/** Kanban of incidents. `cases` carries any status an analyst action set; `onStatus` reports a new one. */
export function CaseBoard({ cases, onStatus }: { cases: readonly Incident[]; onStatus: (id: string, status: demo.IncidentStatus) => void }) {
  const [selectedId, setSelectedId] = useState<string>(cases[0].id);
  const [actionsOf, setActionsOf] = useState<Record<string, { time: string; event: string }[]>>({});
  const selected = cases.find((c) => c.id === selectedId) ?? cases[0];
  const detail = demo.incidentDetail(selected.id);
  const timeline = [...detail.timeline, ...(actionsOf[selected.id] ?? [])];
  const act = (a: (typeof ACTIONS)[number]) => {
    onStatus(selected.id, a.status);
    setActionsOf((m) => ({ ...m, [selected.id]: [...(m[selected.id] ?? []), { time: new Date().toISOString(), event: a.event }] }));
  };
  return (
    <div className="grid gap-4 xl:grid-cols-[1fr_1fr_1fr_24rem]">
      {LANES.map((lane) => {
        const inLane = cases.filter((c) => (lane.statuses as readonly string[]).includes(c.status));
        return (
          <section key={lane.key} aria-label={`${lane.title} cases`} className="rounded-[2rem] border border-neutral-200 bg-neutral-50 p-3 dark:border-white/[0.06] dark:bg-white/[0.02]">
            <header className="flex items-center gap-3 px-2 py-2">
              <LaneIcon ring={lane.ring} half={lane.key === 'progress'} />
              <h3 className="flex-1 text-[15px]">{lane.title}</h3>
              <span className="grid h-7 min-w-7 place-items-center rounded-full bg-neutral-200 px-2 text-xs tabular-nums dark:bg-white/[0.08]">{inLane.length}</span>
            </header>
            <div className="mt-2 space-y-3">
              {inLane.map((c) => <CaseCard key={c.id} c={c} lane={lane} selected={c.id === selected.id} onSelect={() => setSelectedId(c.id)} />)}
              {inLane.length === 0 && <p className="px-2 py-6 text-center text-xs text-neutral-500">No cases</p>}
            </div>
          </section>
        );
      })}
      <aside aria-label="Incident investigation" className="vg-card self-start">
        <div className="flex items-center justify-between">
          <span className="rounded-full bg-neutral-100 px-3 py-1 text-xs text-neutral-600 dark:bg-white/[0.07] dark:text-neutral-300">Investigation</span>
          <span className="text-xs text-neutral-500">{selected.id}</span>
        </div>
        <h3 className="mt-3 text-[15px] font-medium">{caseTitle(selected)}</h3>
        <dl className="mt-4 space-y-3 text-sm">
          {[
            ['Created', fmtTime(selected.opened)],
            ['Status', <Badge key="s" value={selected.status} />],
            ['Severity', <Badge key="p" value={selected.severity} />],
            ['Category', selected.category.replace(/_/g, ' ').toLowerCase()],
            ['Agent', selected.agent],
            ['Assignee', selected.owner],
          ].map(([k, v]) => (
            <div key={String(k)} className="grid grid-cols-[6rem_1fr] items-center gap-2">
              <dt className="text-neutral-500">{k}</dt><dd className="truncate">{v}</dd>
            </div>
          ))}
        </dl>

        <p className="mt-5 text-xs uppercase tracking-wide text-neutral-500">Evidence</p>
        <dl className="mt-2 divide-y divide-neutral-200 rounded-2xl border border-neutral-200 text-sm dark:divide-white/[0.06] dark:border-white/[0.07]">
          {detail.evidence.map((e) => (
            <div key={e.label} className="flex justify-between gap-2 px-3 py-2">
              <dt className="text-neutral-500">{e.label}</dt><dd className="font-mono text-xs tabular-nums">{e.value}</dd>
            </div>
          ))}
        </dl>

        <p className="mt-5 text-xs uppercase tracking-wide text-neutral-500">Affected sessions</p>
        <ul className="mt-2 flex flex-wrap gap-2">
          {detail.sessions.map((s) => (
            <li key={s} className="rounded-lg bg-neutral-100 px-2 py-0.5 font-mono text-xs dark:bg-white/[0.07]">{s}</li>
          ))}
        </ul>

        <p className="mt-5 text-xs uppercase tracking-wide text-neutral-500">Timeline</p>
        <ol className="mt-2 space-y-0 border-l border-neutral-200 pl-4 text-sm dark:border-white/10">
          {timeline.map((t, i) => (
            <li key={`${t.event}-${i}`} className="relative pb-3">
              <span aria-hidden="true" className="absolute -left-[1.3rem] top-1.5 h-2 w-2 rounded-full bg-neutral-400 dark:bg-white/40" />
              <span className="block">{t.event}</span>
              <span className="block text-xs text-neutral-500">{fmtTime(t.time)}</span>
            </li>
          ))}
        </ol>

        <p className="mt-3 text-xs uppercase tracking-wide text-neutral-500">Analyst actions</p>
        <div className="mt-2 flex flex-wrap gap-2">
          {ACTIONS.filter((a) => a.status !== selected.status).map((a) => (
            <button key={a.label} type="button" onClick={() => act(a)}
              className="rounded-full border border-neutral-300 px-3 py-1 text-xs hover:bg-neutral-100 dark:border-white/15 dark:hover:bg-white/[0.08]">
              {a.label}
            </button>
          ))}
        </div>
        <p className="mt-2 text-xs leading-relaxed text-neutral-500">
          Demonstration: actions change this page only and are lost on reload. In VoxGuard every status change is written to the
          append-only audit log; message text is never shown here.
        </p>
      </aside>
    </div>
  );
}
