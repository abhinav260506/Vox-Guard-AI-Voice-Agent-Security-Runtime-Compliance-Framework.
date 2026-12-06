import type { ReactNode } from 'react';
import {
  Bar, BarChart, CartesianGrid, Cell, Legend, Line, LineChart, Pie, PieChart, ReferenceLine,
  ResponsiveContainer, Tooltip, XAxis, YAxis,
} from 'recharts';

export const PALETTE = ['#0ea5e9', '#f59e0b', '#10b981', '#f43f5e', '#8b5cf6', '#94a3b8', '#14b8a6', '#eab308', '#ec4899'];
const tooltipStyle = {
  backgroundColor: 'var(--tip-bg)', color: 'var(--tip-fg)', borderColor: 'var(--tip-border)', borderRadius: 8,
};
const tick = { fill: 'currentColor', fontSize: 12 };

export function PageHeader({ title, description }: { title: string; description: string }) {
  return (
    <div>
      <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
      <p className="mt-1 max-w-3xl text-sm text-slate-600 dark:text-slate-400">{description}</p>
    </div>
  );
}

const NOTICE = {
  demo: 'border-amber-300 bg-amber-50 text-amber-900 dark:border-amber-700/60 dark:bg-amber-950/40 dark:text-amber-200',
  measured: 'border-sky-300 bg-sky-50 text-sky-900 dark:border-sky-700/60 dark:bg-sky-950/40 dark:text-sky-200',
  code: 'border-emerald-300 bg-emerald-50 text-emerald-900 dark:border-emerald-700/60 dark:bg-emerald-950/40 dark:text-emerald-200',
} as const;

export function Notice({ kind, children }: { kind: keyof typeof NOTICE; children: ReactNode }) {
  const label = { demo: 'Demonstration data', measured: 'Measured', code: 'Code defaults' }[kind];
  return (
    <p role="note" className={`rounded-lg border px-4 py-2 text-sm ${NOTICE[kind]}`}>
      <strong className="font-semibold">{label}.</strong> {children}
    </p>
  );
}

export function Panel({ title, subtitle, children, className = '' }: {
  title: string; subtitle?: string; children: ReactNode; className?: string;
}) {
  return (
    <section className={`rounded-xl border border-slate-200 bg-white/90 p-4 shadow-sm transition hover:shadow-md dark:border-slate-800 dark:bg-slate-900/60 dark:shadow-black/30 dark:backdrop-blur dark:hover:border-sky-500/40 ${className}`}>
      <h2 className="text-sm font-semibold">{title}</h2>
      {subtitle && <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">{subtitle}</p>}
      <div className="mt-3">{children}</div>
    </section>
  );
}

const SOURCE_BADGE = {
  demo: ['Demo', 'bg-amber-100 text-amber-800 dark:bg-amber-900/50 dark:text-amber-200'],
  measured: ['Measured', 'bg-sky-100 text-sky-800 dark:bg-sky-900/50 dark:text-sky-200'],
  live: ['Live API', 'bg-emerald-100 text-emerald-800 dark:bg-emerald-900/50 dark:text-emerald-200'],
  code: ['Code', 'bg-emerald-100 text-emerald-800 dark:bg-emerald-900/50 dark:text-emerald-200'],
} as const;

export function Kpi({ label, value, hint, source }: {
  label: string; value: ReactNode; hint?: string; source: keyof typeof SOURCE_BADGE;
}) {
  const [text, cls] = SOURCE_BADGE[source];
  return (
    <div className="rounded-xl border border-slate-200 bg-white/90 p-4 shadow-sm transition hover:shadow-md dark:border-slate-800 dark:bg-slate-900/60 dark:shadow-black/30 dark:backdrop-blur dark:hover:border-sky-500/40">
      <div className="flex items-start justify-between gap-2">
        <p className="text-xs font-medium uppercase tracking-wide text-slate-500 dark:text-slate-400">{label}</p>
        <span className={`rounded px-1.5 py-0.5 text-[10px] font-semibold ${cls}`}>{text}</span>
      </div>
      <p className="mt-2 text-2xl font-semibold tabular-nums">{value}</p>
      {hint && <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">{hint}</p>}
    </div>
  );
}

const TONES: Record<string, string> = {
  CRITICAL: 'bg-red-600 text-white', HIGH: 'bg-orange-500 text-white', MEDIUM: 'bg-amber-400 text-slate-900',
  LOW: 'bg-slate-300 text-slate-900 dark:bg-slate-700 dark:text-slate-100',
  BLOCK: 'bg-red-600 text-white', REVIEW: 'bg-amber-400 text-slate-900', ALLOW: 'bg-emerald-600 text-white',
  OPEN: 'bg-red-100 text-red-800 dark:bg-red-900/50 dark:text-red-200',
  INVESTIGATING: 'bg-amber-100 text-amber-800 dark:bg-amber-900/50 dark:text-amber-200',
  RESOLVED: 'bg-emerald-100 text-emerald-800 dark:bg-emerald-900/50 dark:text-emerald-200',
  FALSE_POSITIVE: 'bg-slate-200 text-slate-800 dark:bg-slate-700 dark:text-slate-100',
  ENFORCE: 'bg-sky-100 text-sky-800 dark:bg-sky-900/50 dark:text-sky-200',
  MONITOR: 'bg-violet-100 text-violet-800 dark:bg-violet-900/50 dark:text-violet-200',
  success: 'bg-emerald-100 text-emerald-800 dark:bg-emerald-900/50 dark:text-emerald-200',
  denied: 'bg-red-100 text-red-800 dark:bg-red-900/50 dark:text-red-200',
};

export function Badge({ value }: { value: string }) {
  return (
    <span className={`inline-block rounded px-2 py-0.5 text-xs font-semibold ${TONES[value] ?? 'bg-slate-200 text-slate-800 dark:bg-slate-700 dark:text-slate-100'}`}>
      {value.replace(/_/g, ' ')}
    </span>
  );
}

export interface Column<T> {
  header: string;
  cell: (row: T) => ReactNode;
  align?: 'right';
}

export function Table<T>({ columns, rows, rowKey, caption }: {
  columns: Column<T>[]; rows: readonly T[]; rowKey: (row: T) => string; caption: string;
}) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[36rem] text-left text-sm">
        <caption className="sr-only">{caption}</caption>
        <thead className="border-b border-slate-200 text-xs uppercase text-slate-500 dark:border-slate-800 dark:text-slate-400">
          <tr>{columns.map((c) => <th key={c.header} scope="col" className={`px-2 py-2 font-medium ${c.align === 'right' ? 'text-right' : ''}`}>{c.header}</th>)}</tr>
        </thead>
        <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
          {rows.map((row) => (
            <tr key={rowKey(row)} className="hover:bg-slate-50 dark:hover:bg-slate-800/50">
              {columns.map((c) => <td key={c.header} className={`px-2 py-2 ${c.align === 'right' ? 'text-right tabular-nums' : ''}`}>{c.cell(row)}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export interface Series { key: string; label: string }

export function LineSeries({ data, xKey, series, height = 260, xNumeric, referenceX, label }: {
  data: readonly object[]; xKey: string; series: Series[]; height?: number; xNumeric?: boolean;
  referenceX?: number; label: string;
}) {
  return (
    <div role="img" aria-label={label} className="text-slate-500 dark:text-slate-400">
      <ResponsiveContainer width="100%" height={height}>
        <LineChart data={data as object[]} margin={{ top: 8, right: 16, bottom: 0, left: 0 }}>
          <CartesianGrid stroke="currentColor" strokeOpacity={0.15} />
          <XAxis dataKey={xKey} tick={tick} type={xNumeric ? 'number' : 'category'} domain={xNumeric ? [0, 1] : undefined} />
          <YAxis tick={tick} width={44} />
          <Tooltip contentStyle={tooltipStyle} />
          <Legend />
          {referenceX !== undefined && <ReferenceLine x={referenceX} stroke="#f43f5e" strokeDasharray="4 4" label={{ value: `selected ${referenceX}`, fill: 'currentColor', fontSize: 11 }} />}
          {series.map((s, i) => <Line key={s.key} dataKey={s.key} name={s.label} stroke={PALETTE[i]} dot={false} strokeWidth={2} />)}
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}

export function Bars({ data, xKey, series, height = 260, horizontal, label }: {
  data: readonly object[]; xKey: string; series: Series[]; height?: number; horizontal?: boolean; label: string;
}) {
  return (
    <div role="img" aria-label={label} className="text-slate-500 dark:text-slate-400">
      <ResponsiveContainer width="100%" height={height}>
        <BarChart data={data as object[]} layout={horizontal ? 'vertical' : 'horizontal'} margin={{ top: 8, right: 16, bottom: 0, left: 0 }}>
          <CartesianGrid stroke="currentColor" strokeOpacity={0.15} />
          {horizontal ? (
            <>
              <XAxis type="number" tick={tick} />
              <YAxis type="category" dataKey={xKey} tick={tick} width={190} />
            </>
          ) : (
            <>
              <XAxis dataKey={xKey} tick={tick} />
              <YAxis tick={tick} width={44} />
            </>
          )}
          <Tooltip contentStyle={tooltipStyle} cursor={{ fillOpacity: 0.1 }} />
          {series.length > 1 && <Legend />}
          {series.map((s, i) => <Bar key={s.key} dataKey={s.key} name={s.label} fill={PALETTE[i]} radius={3} />)}
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

export function Donut({ data, nameKey, valueKey, label, height = 260 }: {
  data: readonly object[]; nameKey: string; valueKey: string; label: string; height?: number;
}) {
  return (
    <div role="img" aria-label={label} className="text-slate-500 dark:text-slate-400">
      <ResponsiveContainer width="100%" height={height}>
        <PieChart>
          <Pie data={data as object[]} dataKey={valueKey} nameKey={nameKey} innerRadius="55%" outerRadius="85%" paddingAngle={2}>
            {data.map((_, i) => <Cell key={i} fill={PALETTE[i % PALETTE.length]} />)}
          </Pie>
          <Tooltip contentStyle={tooltipStyle} />
          <Legend />
        </PieChart>
      </ResponsiveContainer>
    </div>
  );
}

export const fmtInt = (n: number) => new Intl.NumberFormat('en-US').format(n);
export const fmtPct = (ratio: number, digits = 1) => `${(ratio * 100).toFixed(digits)}%`;
export const fmt3 = (n: number) => n.toFixed(3);
export const fmtTime = (iso: string) => iso.replace('T', ' ').slice(0, 16) + ' UTC';
