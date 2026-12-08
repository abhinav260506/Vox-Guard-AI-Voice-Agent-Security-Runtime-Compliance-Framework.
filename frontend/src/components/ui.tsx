import { useId, type ReactNode } from 'react';
import {
  Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Legend, Line, LineChart, Pie, PieChart, ReferenceLine,
  ResponsiveContainer, Tooltip, XAxis, YAxis,
} from 'recharts';

// Monochrome first, with orange and cyan accents. 'currentColor' follows the text colour, so the
// primary series is near-black in light mode and near-white in dark mode.
export const PALETTE = ['currentColor', '#f97316', '#22d3ee', '#a3a3a3', '#ef4444', '#a78bfa', '#facc15', '#34d399', '#737373'];
const tooltipStyle = {
  backgroundColor: 'var(--tip-bg)', color: 'var(--tip-fg)', borderColor: 'var(--tip-border)', borderRadius: 14,
  fontSize: 12, boxShadow: '0 10px 30px rgba(0,0,0,0.35)',
};
const tick = { fill: '#737373', fontSize: 11 };
const CHART_WRAP = 'text-neutral-900 dark:text-neutral-100';

export function PageHeader({ title, description, section = 'VoxGuard', actions }: {
  title: string; description: string; section?: string; actions?: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-4 pt-2">
      <div>
        <h1 className="text-2xl font-light tracking-tight sm:text-3xl">
          <span className="text-neutral-400 dark:text-neutral-500">{section} / </span>{title}
        </h1>
        <p className="mt-2 max-w-3xl text-sm text-neutral-500">{description}</p>
      </div>
      {actions}
    </div>
  );
}

const NOTICE = {
  demo: 'bg-amber-400',
  measured: 'bg-cyan-400',
  code: 'bg-emerald-400',
  live: 'bg-emerald-400',
} as const;

export function Notice({ kind, children }: { kind: keyof typeof NOTICE; children: ReactNode }) {
  const label = { demo: 'Demonstration data', measured: 'Measured', code: 'Code defaults', live: 'Live backend' }[kind];
  return (
    <p role="note" className="flex items-start gap-3 rounded-2xl border border-neutral-200 bg-white/70 px-4 py-2.5 text-xs leading-relaxed text-neutral-600 dark:border-white/[0.06] dark:bg-white/[0.025] dark:text-neutral-400">
      <span aria-hidden="true" className={`mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full ${NOTICE[kind]}`} />
      <span><strong className="font-medium text-neutral-900 dark:text-neutral-200">{label}.</strong> {children}</span>
    </p>
  );
}

export function Panel({ title, subtitle, children, className = '', actions }: {
  title: string; subtitle?: string; children: ReactNode; className?: string; actions?: ReactNode;
}) {
  return (
    <section className={`vg-card ${className}`}>
      <div className="flex items-start justify-between gap-3">
        <div>
          <h2 className="text-[15px] font-normal text-neutral-800 dark:text-neutral-200">{title}</h2>
          {subtitle && <p className="mt-0.5 text-xs text-neutral-500">{subtitle}</p>}
        </div>
        {actions}
      </div>
      <div className="mt-4">{children}</div>
    </section>
  );
}

const SOURCE_DOT = {
  demo: ['Demo', 'bg-amber-400'],
  measured: ['Measured', 'bg-cyan-400'],
  live: ['Live API', 'bg-emerald-400'],
  code: ['Code', 'bg-emerald-400'],
} as const;

function SourceTag({ source }: { source: keyof typeof SOURCE_DOT }) {
  const [text, dot] = SOURCE_DOT[source];
  return (
    <span className="inline-flex items-center gap-1.5 text-[10px] uppercase tracking-wider text-neutral-500">
      <span aria-hidden="true" className={`h-1.5 w-1.5 rounded-full ${dot}`} />{text}
    </span>
  );
}

/** Smooth path through points (Catmull-Rom converted to cubic Béziers). */
function smoothPath(pts: readonly [number, number][]): string {
  if (pts.length < 2) return '';
  let d = `M${pts[0][0]},${pts[0][1]}`;
  for (let i = 0; i < pts.length - 1; i += 1) {
    const p0 = pts[i - 1] ?? pts[i];
    const p1 = pts[i];
    const p2 = pts[i + 1];
    const p3 = pts[i + 2] ?? p2;
    const c1 = [p1[0] + (p2[0] - p0[0]) / 6, p1[1] + (p2[1] - p0[1]) / 6];
    const c2 = [p2[0] - (p3[0] - p1[0]) / 6, p2[1] - (p3[1] - p1[1]) / 6];
    d += ` C${c1[0].toFixed(1)},${c1[1].toFixed(1)} ${c2[0].toFixed(1)},${c2[1].toFixed(1)} ${p2[0]},${p2[1]}`;
  }
  return d;
}

/** Sparkline with two ring markers and a shaded window between them. */
export function Sparkline({ values, height = 64, className = '' }: { values: readonly number[]; height?: number; className?: string }) {
  const id = useId().replace(/:/g, '');
  const w = 240;
  const h = height;
  const min = Math.min(...values);
  const span = Math.max(...values) - min || 1;
  const pts = values.map((v, i) => [
    Math.round((i / (values.length - 1)) * (w - 12) + 6),
    Math.round(h - 8 - ((v - min) / span) * (h - 18)),
  ] as [number, number]);
  const a = pts[Math.floor(pts.length * 0.3)];
  const b = pts[Math.floor(pts.length * 0.78)];
  return (
    <svg viewBox={`0 0 ${w} ${h}`} className={`w-full ${className}`} style={{ height: h }} preserveAspectRatio="none" aria-hidden="true">
      <defs>
        <linearGradient id={`band${id}`} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="currentColor" stopOpacity="0.14" />
          <stop offset="100%" stopColor="currentColor" stopOpacity="0" />
        </linearGradient>
      </defs>
      <line x1="0" x2={w} y1={h - 26} y2={h - 26} stroke="currentColor" strokeOpacity="0.12" strokeDasharray="2 4" />
      <rect x={b[0]} y="0" width={w - b[0]} height={h} fill={`url(#band${id})`} />
      <path d={smoothPath(pts)} fill="none" stroke="currentColor" strokeWidth="1.6" vectorEffect="non-scaling-stroke" />
      {[a, b].map(([x, y]) => (
        <circle key={x} cx={x} cy={y} r="3.5" fill="var(--tip-bg)" stroke="currentColor" strokeWidth="1.5" vectorEffect="non-scaling-stroke" />
      ))}
    </svg>
  );
}

export function Kpi({ label, value, hint, source, chip, spark, trend }: {
  label: string; value: ReactNode; hint?: string; source: keyof typeof SOURCE_DOT;
  chip?: string; spark?: readonly number[]; trend?: 'up' | 'down';
}) {
  return (
    <div className="vg-card flex flex-col">
      <div className="flex items-start justify-between gap-2">
        <p className="text-[15px] text-neutral-500 dark:text-neutral-400">{label}</p>
        <SourceTag source={source} />
      </div>
      {spark && <div className="mt-2 text-neutral-800 dark:text-neutral-200"><Sparkline values={spark} height={46} /></div>}
      <div className="mt-auto flex flex-wrap items-center gap-3 pt-3">
        <p className="text-4xl font-light tabular-nums tracking-tight">{value}</p>
        {chip && (
          <span className="vg-chip">
            {chip}
            {trend && <span aria-hidden="true" className="grid h-4 w-4 place-items-center rounded-full border border-neutral-400/40 text-[10px]">{trend === 'up' ? '↑' : '↓'}</span>}
          </span>
        )}
      </div>
      {hint && <p className="mt-2 text-xs text-neutral-500">{hint}</p>}
    </div>
  );
}

const TONES: Record<string, string> = {
  CRITICAL: 'bg-[#f0523a] text-white', HIGH: 'bg-orange-500 text-white', MEDIUM: 'bg-[#f5a524] text-neutral-950',
  LOW: 'bg-neutral-200 text-neutral-900',
  BLOCK: 'bg-[#f0523a] text-white', REVIEW: 'bg-[#f5a524] text-neutral-950', ALLOW: 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-300',
  REDACT: 'bg-cyan-500/15 text-cyan-700 dark:text-cyan-300',
  OPEN: 'bg-red-500/15 text-red-600 dark:text-red-300',
  INVESTIGATING: 'bg-amber-500/15 text-amber-700 dark:text-amber-300',
  RESOLVED: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300',
  FALSE_POSITIVE: 'bg-neutral-500/15 text-neutral-600 dark:text-neutral-300',
  ENFORCE: 'bg-neutral-900 text-white dark:bg-white dark:text-black',
  MONITOR: 'bg-neutral-500/15 text-neutral-700 dark:text-neutral-300',
  success: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300',
  denied: 'bg-red-500/15 text-red-600 dark:text-red-300',
  PASS: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300',
  FLAGGED: 'bg-amber-500/15 text-amber-700 dark:text-amber-300',
  FAIL: 'bg-[#f0523a] text-white',
};

// Title-case constant-style values (CRITICAL, FALSE_POSITIVE); leave names such as billing-agent unchanged.
const title = (v: string) => (v === v.toUpperCase() ? v.replace(/_/g, ' ').toLowerCase().replace(/^\w/, (c) => c.toUpperCase()) : v);

export function Badge({ value }: { value: string }) {
  return (
    <span className={`inline-block whitespace-nowrap rounded-md px-2 py-0.5 text-xs font-medium ${TONES[value] ?? 'bg-neutral-500/15 text-neutral-700 dark:text-neutral-200'}`}>
      {title(value)}
    </span>
  );
}

export interface Column<T> {
  header: string;
  cell: (row: T) => ReactNode;
  align?: 'right';
}

export function Table<T>({ columns, rows, rowKey, caption, onRowClick, selectedKey, empty = 'Nothing matches the current filters.' }: {
  columns: Column<T>[]; rows: readonly T[]; rowKey: (row: T) => string; caption: string;
  onRowClick?: (row: T) => void; selectedKey?: string | null; empty?: string;
}) {
  return (
    <div className="-mx-5 overflow-x-auto">
      <table className="w-full min-w-[36rem] text-left text-sm">
        <caption className="sr-only">{caption}</caption>
        <thead className="bg-neutral-50 text-xs text-neutral-500 dark:bg-white/[0.03]">
          <tr>{columns.map((c) => <th key={c.header} scope="col" className={`px-5 py-3 font-normal ${c.align === 'right' ? 'text-right' : ''}`}>{c.header}</th>)}</tr>
        </thead>
        <tbody className="divide-y divide-neutral-100 dark:divide-white/[0.05]">
          {rows.length === 0 && (
            <tr><td colSpan={columns.length} className="px-5 py-6 text-center text-sm text-neutral-500">{empty}</td></tr>
          )}
          {rows.map((row) => {
            const key = rowKey(row);
            const selected = selectedKey === key;
            return (
              <tr
                key={key}
                onClick={onRowClick ? () => onRowClick(row) : undefined}
                onKeyDown={onRowClick ? (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onRowClick(row); } } : undefined}
                tabIndex={onRowClick ? 0 : undefined}
                aria-selected={onRowClick ? selected : undefined}
                className={`text-neutral-700 transition dark:text-neutral-300 ${onRowClick ? 'cursor-pointer' : ''} ${selected
                  ? 'bg-neutral-100 dark:bg-white/[0.07]' : 'hover:bg-neutral-50 dark:hover:bg-white/[0.03]'}`}
              >
                {columns.map((c) => <td key={c.header} className={`px-5 py-3 ${c.align === 'right' ? 'text-right tabular-nums' : ''}`}>{c.cell(row)}</td>)}
              </tr>
            );
          })}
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
    <div role="img" aria-label={label} className={CHART_WRAP}>
      <ResponsiveContainer width="100%" height={height}>
        <LineChart data={data as object[]} margin={{ top: 8, right: 16, bottom: 0, left: 0 }}>
          <CartesianGrid stroke="currentColor" strokeOpacity={0.07} vertical={false} />
          <XAxis dataKey={xKey} tick={tick} axisLine={false} tickLine={false} type={xNumeric ? 'number' : 'category'} domain={xNumeric ? [0, 1] : undefined} />
          <YAxis tick={tick} width={44} axisLine={false} tickLine={false} />
          <Tooltip contentStyle={tooltipStyle} />
          <Legend iconType="circle" iconSize={8} wrapperStyle={{ fontSize: 12, color: '#737373' }} />
          {referenceX !== undefined && <ReferenceLine x={referenceX} stroke="#f97316" strokeDasharray="4 4" label={{ value: `selected ${referenceX}`, fill: '#f97316', fontSize: 11 }} />}
          {series.map((s, i) => <Line key={s.key} type="monotone" dataKey={s.key} name={s.label} stroke={PALETTE[i]} dot={false} strokeWidth={i === 0 ? 2 : 1.6} />)}
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}

/** Single smooth area series with a fading fill, for hero charts. */
export function AreaSeries({ data, xKey, yKey, label, height = 160 }: {
  data: readonly object[]; xKey: string; yKey: string; label: string; height?: number;
}) {
  const id = useId().replace(/:/g, '');
  return (
    <div role="img" aria-label={label} className={CHART_WRAP}>
      <ResponsiveContainer width="100%" height={height}>
        <AreaChart data={data as object[]} margin={{ top: 8, right: 4, bottom: 0, left: 4 }}>
          <defs>
            <linearGradient id={`area${id}`} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="currentColor" stopOpacity={0.22} />
              <stop offset="100%" stopColor="currentColor" stopOpacity={0} />
            </linearGradient>
          </defs>
          <XAxis dataKey={xKey} hide />
          <YAxis hide domain={[(min: number) => min * 0.4, (max: number) => max * 1.15]} />
          <Tooltip contentStyle={tooltipStyle} />
          <Area type="monotone" dataKey={yKey} stroke="currentColor" strokeWidth={1.8} fill={`url(#area${id})`} activeDot={{ r: 5, fill: 'var(--tip-bg)', stroke: 'currentColor', strokeWidth: 2 }} />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}

export function Bars({ data, xKey, series, height = 260, horizontal, label }: {
  data: readonly object[]; xKey: string; series: Series[]; height?: number; horizontal?: boolean; label: string;
}) {
  // Two-series bars use the orange / cyan pairing; single series use the monochrome primary.
  const colours = series.length > 1 ? ['#f97316', '#0e7490', '#a3a3a3'] : ['currentColor'];
  return (
    <div role="img" aria-label={label} className={CHART_WRAP}>
      <ResponsiveContainer width="100%" height={height}>
        <BarChart data={data as object[]} layout={horizontal ? 'vertical' : 'horizontal'} margin={{ top: 8, right: 16, bottom: 0, left: 0 }} barGap={3}>
          <CartesianGrid stroke="currentColor" strokeOpacity={0.07} vertical={!!horizontal} horizontal={!horizontal} />
          {horizontal ? (
            <>
              <XAxis type="number" tick={tick} axisLine={false} tickLine={false} />
              <YAxis type="category" dataKey={xKey} tick={tick} width={190} axisLine={false} tickLine={false} />
            </>
          ) : (
            <>
              <XAxis dataKey={xKey} tick={tick} axisLine={false} tickLine={false} />
              <YAxis tick={tick} width={44} axisLine={false} tickLine={false} />
            </>
          )}
          <Tooltip contentStyle={tooltipStyle} cursor={{ fill: 'currentColor', fillOpacity: 0.05 }} />
          {series.length > 1 && <Legend iconType="circle" iconSize={8} wrapperStyle={{ fontSize: 12, color: '#737373' }} />}
          {series.map((s, i) => <Bar key={s.key} dataKey={s.key} name={s.label} fill={colours[i % colours.length]} fillOpacity={series.length > 1 ? 1 : 0.85} radius={6} maxBarSize={22} />)}
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

const RING_OPACITY = [1, 0.55, 0.32, 0.18, 0.1, 0.06];

/** Monochrome ring with the total in the centre and a legend of counts and shares underneath. */
export function Donut({ data, nameKey, valueKey, label, height = 210, centerLabel = 'Total' }: {
  data: readonly object[]; nameKey: string; valueKey: string; label: string; height?: number; centerLabel?: string;
}) {
  const rows = data as Record<string, string | number>[];
  const total = rows.reduce((s, r) => s + Number(r[valueKey]), 0);
  return (
    <div className={CHART_WRAP}>
      <div role="img" aria-label={label} className="relative">
        <ResponsiveContainer width="100%" height={height}>
          <PieChart>
            <Pie data={rows} dataKey={valueKey} nameKey={nameKey} innerRadius="74%" outerRadius="94%" paddingAngle={3} cornerRadius={8} stroke="none" startAngle={90} endAngle={-270}>
              {rows.map((_, i) => <Cell key={i} fill="currentColor" fillOpacity={RING_OPACITY[i % RING_OPACITY.length]} />)}
            </Pie>
            <Tooltip contentStyle={tooltipStyle} />
          </PieChart>
        </ResponsiveContainer>
        <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
          <p className="text-4xl font-light tabular-nums">{fmtInt(total)}</p>
          <p className="text-xs text-neutral-500">{centerLabel}</p>
        </div>
      </div>
      <ul className="mt-3 divide-y divide-neutral-100 text-sm dark:divide-white/[0.06]">
        {rows.map((r, i) => (
          <li key={String(r[nameKey])} className="flex items-center gap-3 py-2">
            <span aria-hidden="true" className="h-2.5 w-2.5 rounded-full bg-current ring-1 ring-neutral-400/50" style={{ opacity: Math.max(RING_OPACITY[i % RING_OPACITY.length], 0.25) }} />
            <span className="flex-1 text-neutral-600 dark:text-neutral-300">{title(String(r[nameKey]))}</span>
            <span className="tabular-nums">{fmtInt(Number(r[valueKey]))}</span>
            <span className="w-12 text-right text-xs tabular-nums text-neutral-500">{total ? Math.round((Number(r[valueKey]) / total) * 100) : 0}%</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

export const fmtInt = (n: number) => new Intl.NumberFormat('en-US').format(n);
export const fmtPct = (ratio: number, digits = 1) => `${(ratio * 100).toFixed(digits)}%`;
export const fmt3 = (n: number) => n.toFixed(3);
export const fmtTime = (iso: string) => iso.replace('T', ' ').slice(0, 16) + ' UTC';
