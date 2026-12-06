import { useEffect, useState } from 'react';
import { PolarAngleAxis, RadialBar, RadialBarChart, ResponsiveContainer } from 'recharts';
import { Badge } from './ui';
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
    <ol className="flex gap-2 overflow-x-auto pb-1" aria-label="VoxGuard processing pipeline">
      {STAGES.map((s, i) => (
        <li key={s.name} className="flex items-center gap-2">
          <div className={`min-w-[8.5rem] rounded-lg border px-3 py-2 ${s.state === 'built'
            ? 'border-emerald-400/60 bg-emerald-50 dark:border-emerald-500/40 dark:bg-emerald-500/10'
            : 'border-dashed border-slate-300 bg-slate-50 dark:border-slate-700 dark:bg-slate-800/40'}`}>
            <p className="flex items-center gap-1.5 text-xs font-semibold">
              <span className={`h-2 w-2 rounded-full ${s.state === 'built' ? 'animate-pulse bg-emerald-500' : 'bg-slate-400'}`} />
              {s.name}
            </p>
            <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">{s.detail}</p>
            <p className={`mt-1 text-[10px] font-semibold uppercase tracking-wide ${s.state === 'built' ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-400'}`}>{s.state}</p>
          </div>
          {i < STAGES.length - 1 && <span aria-hidden="true" className="text-slate-400">→</span>}
        </li>
      ))}
    </ol>
  );
}

export function Gauge({ value, label, sub }: { value: number; label: string; sub: string }) {
  const pct = Math.round(value * 1000) / 10;
  return (
    <div className="relative" role="img" aria-label={`${label}: ${pct}%`}>
      <ResponsiveContainer width="100%" height={200}>
        <RadialBarChart innerRadius="72%" outerRadius="100%" data={[{ v: pct }]} startAngle={210} endAngle={-30}>
          <defs>
            <linearGradient id="gaugeGrad" x1="0" y1="0" x2="1" y2="0">
              <stop offset="0%" stopColor="#0ea5e9" />
              <stop offset="100%" stopColor="#10b981" />
            </linearGradient>
          </defs>
          <PolarAngleAxis type="number" domain={[0, 100]} tick={false} />
          <RadialBar dataKey="v" cornerRadius={10} fill="url(#gaugeGrad)" background={{ fill: 'rgba(148,163,184,0.15)' }} />
        </RadialBarChart>
      </ResponsiveContainer>
      <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
        <p className="text-3xl font-bold tabular-nums">{pct}%</p>
        <p className="text-xs font-medium">{label}</p>
        <p className="max-w-[12rem] text-center text-[10px] text-slate-500 dark:text-slate-400">{sub}</p>
      </div>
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
        <li key={`${r.id}-${offset}`} className={`flex items-center justify-between gap-3 rounded-lg border border-slate-200 px-3 py-2 text-sm transition-all dark:border-slate-800 ${i === 0 ? 'bg-sky-50 dark:bg-sky-500/10' : ''}`}>
          <span className="flex items-center gap-2">
            <span className={`h-2 w-2 rounded-full ${r.decision === 'BLOCK' ? 'bg-red-500' : r.decision === 'REVIEW' ? 'bg-amber-400' : 'bg-emerald-500'}`} />
            <code className="font-mono text-xs">{r.session}</code>
            <span className="hidden text-slate-500 sm:inline dark:text-slate-400">{r.agent}</span>
          </span>
          <span className="flex items-center gap-2">
            <span className="text-xs tabular-nums text-slate-500 dark:text-slate-400">score {r.score.toFixed(2)}</span>
            <Badge value={r.decision} />
          </span>
        </li>
      ))}
    </ul>
  );
}
