import type { ReactNode } from 'react';
import { Sparkline, fmtInt, fmtTime } from './ui';
import type { Readiness } from '../services/api';

// ---------------------------------------------------------------------------------------------
// Severity tiles (after the SIEM "Critical / High / Medium / Low alerts" row).

export const SEVERITY_STYLE = {
  CRITICAL: { label: 'Critical', bg: 'from-[#c62828] to-[#8e1b1b]', icon: '⚠' },
  HIGH: { label: 'High', bg: 'from-[#ef6c00] to-[#b44f00]', icon: '⚠' },
  MEDIUM: { label: 'Medium', bg: 'from-[#f2a516] to-[#c27f05]', icon: '⚑' },
  LOW: { label: 'Low', bg: 'from-[#3f8f3f] to-[#2b6a2b]', icon: '✓' },
} as const;
export type SeverityKey = keyof typeof SEVERITY_STYLE;

export function SeverityTiles({ counts, deltas, caption }: {
  counts: Record<SeverityKey, number>; deltas?: Partial<Record<SeverityKey, number>>; caption: string;
}) {
  const order: SeverityKey[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
  return (
    <div role="group" aria-label={caption} className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
      {order.map((s) => {
        const st = SEVERITY_STYLE[s];
        const d = deltas?.[s];
        return (
          <div key={s} className={`relative overflow-hidden rounded-[1.5rem] bg-gradient-to-br ${st.bg} p-4 text-white shadow-lg`}>
            <span aria-hidden="true" className="absolute -right-3 -top-4 text-7xl opacity-15">{st.icon}</span>
            <div className="flex items-center gap-3">
              <span aria-hidden="true" className="grid h-10 w-10 place-items-center rounded-xl bg-white/15 text-xl">{st.icon}</span>
              <div>
                <p className="text-sm font-medium text-white/85">{st.label} threats</p>
                <p className="text-3xl font-semibold tabular-nums leading-tight">{fmtInt(counts[s])}</p>
              </div>
              {d !== undefined && (
                <span className="ml-auto rounded-full bg-black/20 px-2 py-0.5 text-xs tabular-nums" title="Change against the previous 24 hours">
                  {d >= 0 ? '↑' : '↓'} {Math.abs(d)}
                </span>
              )}
            </div>
          </div>
        );
      })}
    </div>
  );
}

// ---------------------------------------------------------------------------------------------

export function RangeTabs<T extends string>({ value, options, onChange, label }: {
  value: T; options: readonly { value: T; label: string }[]; onChange: (v: T) => void; label: string;
}) {
  return (
    <div role="tablist" aria-label={label} className="inline-flex rounded-full border border-neutral-200 p-0.5 dark:border-white/10">
      {options.map((o) => (
        <button
          key={o.value} type="button" role="tab" aria-selected={value === o.value} onClick={() => onChange(o.value)}
          className={`rounded-full px-3 py-1 text-xs transition ${value === o.value
            ? 'bg-neutral-900 text-white dark:bg-white dark:text-black'
            : 'text-neutral-500 hover:text-neutral-900 dark:hover:text-white'}`}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}

// ---------------------------------------------------------------------------------------------

export const DECISION_COLOUR: Record<string, string> = { ALLOW: '#34d399', REDACT: '#22d3ee', BLOCK: '#f0523a' };
const DECISION_HELP: Record<string, string> = {
  ALLOW: 'passed to the agent',
  REDACT: 'passed with personal data removed',
  BLOCK: 'stopped before the agent acted',
};

export function SplitBar({ parts, label }: { parts: { key: string; count: number }[]; label: string }) {
  const total = parts.reduce((s, p) => s + p.count, 0) || 1;
  return (
    <div>
      <div role="img" aria-label={label} className="flex h-4 overflow-hidden rounded-full bg-neutral-200 dark:bg-white/10">
        {parts.map((p) => (
          <span key={p.key} title={`${p.key}: ${fmtInt(p.count)}`} style={{ width: `${(p.count / total) * 100}%`, backgroundColor: DECISION_COLOUR[p.key] ?? '#a3a3a3' }} />
        ))}
      </div>
      <ul className="mt-4 space-y-3">
        {parts.map((p) => (
          <li key={p.key} className="flex items-center gap-3 text-sm">
            <span aria-hidden="true" className="h-3 w-3 rounded" style={{ backgroundColor: DECISION_COLOUR[p.key] ?? '#a3a3a3' }} />
            <span className="w-16 font-medium">{p.key}</span>
            <span className="flex-1 text-xs text-neutral-500">{DECISION_HELP[p.key] ?? ''}</span>
            <span className="tabular-nums">{fmtInt(p.count)}</span>
            <span className="w-12 text-right text-xs tabular-nums text-neutral-500">{((p.count / total) * 100).toFixed(1)}%</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

// ---------------------------------------------------------------------------------------------
// Real backend connectivity, from the readiness poll.

export function BackendHealth({ readiness }: { readiness: Readiness }) {
  const state = {
    loading: ['Checking…', 'bg-neutral-400', 'The first readiness check is in progress.'],
    ready: ['Connected', 'bg-emerald-400', 'The API answered and every dependency check passed.'],
    not_ready: ['Degraded', 'bg-amber-400', 'The API answered, but a dependency check failed. Writes are refused (fail closed).'],
    unreachable: ['Unreachable', 'bg-red-500', readiness.kind === 'unreachable' ? readiness.message : ''],
  }[readiness.kind] as [string, string, string];
  const hasChecks = readiness.kind === 'ready' || readiness.kind === 'not_ready';
  const rows: [string, ReactNode][] = [
    ['Endpoint', <code key="e" className="font-mono text-xs">GET /api/health/ready</code>],
    ['Round trip', hasChecks && readiness.latencyMs !== undefined ? `${readiness.latencyMs} ms` : '—'],
    ['Last checked', hasChecks && readiness.checkedAt ? fmtTime(readiness.checkedAt).replace(' UTC', '') : '—'],
    ['Refresh', 'every 30 s'],
  ];
  return (
    <div>
      <div className="flex items-center gap-3">
        <span aria-hidden="true" className={`h-3 w-3 rounded-full ${state[1]} ${readiness.kind === 'ready' ? 'shadow-[0_0_10px_3px_rgba(52,211,153,0.45)]' : ''}`} />
        <p className="text-2xl font-light">{state[0]}</p>
      </div>
      <p className="mt-1 text-xs text-neutral-500">{state[2]}</p>
      {hasChecks && (
        <ul className="mt-4 flex flex-wrap gap-2">
          {Object.entries(readiness.checks).map(([name, s]) => (
            <li key={name} className={`rounded-lg px-2.5 py-1 text-xs ${s === 'ok' ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300' : 'bg-red-500/15 text-red-600 dark:text-red-300'}`}>
              {name}: {s === 'ok' ? 'ok' : 'unavailable'}
            </li>
          ))}
        </ul>
      )}
      <dl className="mt-4 divide-y divide-neutral-100 text-sm dark:divide-white/[0.06]">
        {rows.map(([k, v]) => (
          <div key={k} className="flex justify-between gap-3 py-2"><dt className="text-neutral-500">{k}</dt><dd className="tabular-nums">{v}</dd></div>
        ))}
      </dl>
    </div>
  );
}

// ---------------------------------------------------------------------------------------------
// Per-agent activity (after the "Current Alerts" column with coloured sparklines).

export function AgentHealthList({ agents }: {
  agents: readonly { agent: string; status: 'healthy' | 'degraded'; perMinute: number; p95ms: number; blockRate: number; delta: number; lastSeenSec: number; spark: readonly number[] }[];
}) {
  return (
    <ul className="divide-y divide-neutral-100 dark:divide-white/[0.06]">
      {agents.map((a) => (
        <li key={a.agent} className="grid grid-cols-[1fr_7rem] items-center gap-3 py-3">
          <div>
            <p className="flex items-center gap-2 text-sm">
              <span aria-hidden="true" className={`h-2 w-2 rounded-full ${a.status === 'healthy' ? 'bg-emerald-400' : 'bg-amber-400'}`} />
              {a.agent}
              <span className={`text-[10px] uppercase tracking-wider ${a.status === 'healthy' ? 'text-emerald-600 dark:text-emerald-400' : 'text-amber-600 dark:text-amber-400'}`}>{a.status}</span>
            </p>
            <p className="mt-1 flex items-baseline gap-2">
              <span className="text-2xl font-light tabular-nums">{a.perMinute}</span>
              <span className="text-xs text-neutral-500">msg/min</span>
              <span className={`text-xs tabular-nums ${a.delta >= 0 ? 'text-[#f0523a]' : 'text-emerald-500'}`}>{a.delta >= 0 ? '↑' : '↓'}{Math.abs(a.delta)}</span>
            </p>
            <p className="text-[11px] text-neutral-500">p95 {a.p95ms} ms · block rate {a.blockRate}% · seen {a.lastSeenSec}s ago</p>
          </div>
          <div className={a.status === 'healthy' ? 'text-[#f0523a]' : 'text-amber-400'}><Sparkline values={a.spark} height={40} /></div>
        </li>
      ))}
    </ul>
  );
}

// ---------------------------------------------------------------------------------------------
// Coverage grid (after the "MITRE ATT&CK Threat Detections" tiles), using the OWASP LLM Top 10.

export function CoverageGrid({ items }: { items: readonly { id: string; name: string; categories: readonly string[]; count: number; delta: number }[] }) {
  const max = Math.max(1, ...items.map((i) => i.count));
  return (
    <ul className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
      {items.map((i) => {
        const covered = i.categories.length > 0;
        const intensity = covered ? 0.25 + (i.count / max) * 0.6 : 0;
        return (
          <li
            key={i.id}
            title={covered ? `Detected by: ${i.categories.join(', ')}` : 'Not monitored by VoxGuard detection yet'}
            className={`rounded-2xl p-3 text-center ${covered ? 'text-white' : 'border border-dashed border-neutral-300 text-neutral-500 dark:border-white/10'}`}
            style={covered ? { backgroundColor: `rgba(37, 99, 235, ${intensity})` } : undefined}
          >
            <p className="text-[11px] opacity-80">{i.id}</p>
            <p className="mt-0.5 min-h-[2rem] text-xs leading-tight">{i.name}</p>
            {covered ? (
              <p className="mt-1 text-xl font-semibold tabular-nums">
                {fmtInt(i.count)} <span className="text-xs font-normal">{i.delta >= 0 ? '↑' : '↓'}{Math.abs(i.delta)}</span>
              </p>
            ) : <p className="mt-1 text-xs">Not monitored</p>}
          </li>
        );
      })}
    </ul>
  );
}

// ---------------------------------------------------------------------------------------------

export function ScoreRing({ score, label }: { score: number; label: string }) {
  const r = 52;
  const c = 2 * Math.PI * r;
  const colour = score >= 85 ? '#34d399' : score >= 60 ? '#22d3ee' : '#f0523a';
  return (
    <div className="relative h-40 w-40" role="img" aria-label={`${label}: ${score} out of 100`}>
      <svg viewBox="0 0 120 120" className="h-full w-full -rotate-90">
        <circle cx="60" cy="60" r={r} fill="none" stroke="currentColor" strokeOpacity="0.1" strokeWidth="10" />
        <circle cx="60" cy="60" r={r} fill="none" stroke={colour} strokeWidth="10" strokeLinecap="round" strokeDasharray={`${(score / 100) * c} ${c}`} />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <p className="text-4xl font-light tabular-nums">{score}</p>
        <p className="text-xs text-neutral-500">/ 100</p>
      </div>
    </div>
  );
}

export function StatBlock({ value, label, sub, colour }: { value: ReactNode; label: string; sub?: string; colour: string }) {
  return (
    <div className="flex flex-col items-center px-2 text-center">
      <p className="text-3xl font-light tabular-nums">{value}</p>
      <p className="text-sm text-neutral-500">{label}</p>
      {sub && <p className="text-xs text-neutral-500">{sub}</p>}
      <span aria-hidden="true" className="mt-2 h-1 w-16 rounded-full" style={{ backgroundColor: colour }} />
    </div>
  );
}

// ---------------------------------------------------------------------------------------------
// Side detail panel for a selected row. Not modal: the table stays usable beside it.

export function DetailPanel({ title, subtitle, onClose, children }: {
  title: string; subtitle?: string; onClose: () => void; children: ReactNode;
}) {
  return (
    <aside aria-label={title} className="vg-card self-start xl:sticky xl:top-24">
      <div className="flex items-start justify-between gap-3">
        <div>
          <h3 className="text-[15px] font-medium">{title}</h3>
          {subtitle && <p className="mt-0.5 text-xs text-neutral-500">{subtitle}</p>}
        </div>
        <button type="button" onClick={onClose} aria-label="Close details" className="grid h-8 w-8 place-items-center rounded-full text-neutral-500 hover:bg-neutral-100 dark:hover:bg-white/[0.08]">✕</button>
      </div>
      <div className="mt-4 space-y-4 text-sm">{children}</div>
    </aside>
  );
}

export function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div>
      <p className="text-[11px] uppercase tracking-wider text-neutral-500">{label}</p>
      <div className="mt-1 break-words">{children}</div>
    </div>
  );
}

export function ConfidenceBar({ value }: { value: number }) {
  const colour = value >= 0.9 ? '#c62828' : value >= 0.75 ? '#ef6c00' : value >= 0.5 ? '#f2a516' : '#3f8f3f';
  return (
    <span className="inline-flex items-center gap-2">
      <span className="h-1.5 w-16 rounded-full bg-neutral-200 dark:bg-white/10"><span className="block h-1.5 rounded-full" style={{ width: `${value * 100}%`, backgroundColor: colour }} /></span>
      <span className="tabular-nums">{value.toFixed(2)}</span>
    </span>
  );
}

export function FilterChips<T extends string>({ value, options, onChange, label }: {
  value: T; options: readonly T[]; onChange: (v: T) => void; label: string;
}) {
  return (
    <div role="group" aria-label={label} className="flex flex-wrap gap-1.5">
      {options.map((o) => (
        <button
          key={o} type="button" aria-pressed={value === o} onClick={() => onChange(o)}
          className={`rounded-full px-3 py-1 text-xs transition ${value === o
            ? 'bg-neutral-900 text-white dark:bg-white dark:text-black'
            : 'bg-neutral-100 text-neutral-600 hover:bg-neutral-200 dark:bg-white/[0.06] dark:text-neutral-300 dark:hover:bg-white/[0.1]'}`}
        >
          {o === 'ALL' ? 'All' : o.replace(/_/g, ' ').toLowerCase().replace(/^\w/, (c) => c.toUpperCase())}
        </button>
      ))}
    </div>
  );
}
