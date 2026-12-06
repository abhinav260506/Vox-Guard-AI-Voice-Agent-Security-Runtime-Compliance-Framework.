import { useEffect, useState } from 'react';
import { NavLink, Outlet } from 'react-router-dom';
import { NAV_ITEMS } from '../navigation';
import { getReadiness, type Readiness } from '../services/api';
import {
  applyTheme, readThemePreference, resolveTheme, systemPrefersDark, writeThemePreference, type ThemePreference,
} from '../lib/theme';

const REFRESH_MS = 30_000;

export function useReadiness(): Readiness {
  const [state, setState] = useState<Readiness>({ kind: 'loading' });
  useEffect(() => {
    let controller: AbortController | undefined;
    const run = async () => {
      controller?.abort();
      controller = new AbortController();
      const signal = controller.signal;
      try {
        const result = await getReadiness(signal);
        if (!signal.aborted) setState(result);
      } catch {
        // Only an aborted request reaches here (unmount or a newer poll); its result is not needed.
      }
    };
    void run();
    const timer = window.setInterval(() => void run(), REFRESH_MS);
    return () => {
      window.clearInterval(timer);
      controller?.abort();
    };
  }, []);
  return state;
}

function ApiPill({ state }: { state: Readiness }) {
  const map = {
    loading: ['Checking API…', 'bg-slate-200 text-slate-700 dark:bg-slate-800 dark:text-slate-300'],
    ready: ['API ready', 'bg-emerald-100 text-emerald-800 dark:bg-emerald-900/50 dark:text-emerald-200'],
    not_ready: ['API not ready', 'bg-amber-100 text-amber-800 dark:bg-amber-900/50 dark:text-amber-200'],
    unreachable: ['API unreachable', 'bg-red-100 text-red-800 dark:bg-red-900/50 dark:text-red-200'],
  } as const;
  const [text, cls] = map[state.kind];
  const title = state.kind === 'unreachable' ? state.message : 'GET /health/ready';
  return (
    <span role="status" title={title} className={`rounded-full px-3 py-1 text-xs font-semibold ${cls}`}>
      <span aria-hidden="true">● </span>{text}
    </span>
  );
}

function ThemeSelect() {
  const [preference, setPreference] = useState<ThemePreference>(() => readThemePreference(window.localStorage));
  useEffect(() => {
    applyTheme(resolveTheme(preference, systemPrefersDark()));
    if (preference !== 'system') return;
    const media = window.matchMedia('(prefers-color-scheme: dark)');
    const onChange = () => applyTheme(resolveTheme('system', media.matches));
    media.addEventListener('change', onChange);
    return () => media.removeEventListener('change', onChange);
  }, [preference]);
  return (
    <label className="flex items-center gap-2 text-xs text-slate-600 dark:text-slate-400">
      Theme
      <select
        value={preference}
        onChange={(e) => {
          const next = e.target.value as ThemePreference;
          writeThemePreference(window.localStorage, next);
          setPreference(next);
        }}
        className="rounded-md border border-slate-300 bg-white px-2 py-1 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
      >
        <option value="system">System</option>
        <option value="dark">Dark</option>
        <option value="light">Light</option>
      </select>
    </label>
  );
}

export function AppShell() {
  const readiness = useReadiness();
  return (
    <div className="min-h-screen md:flex">
      <aside className="border-b border-slate-200 bg-white md:fixed md:inset-y-0 md:w-64 md:border-b-0 md:border-r dark:border-slate-800 dark:bg-slate-900">
        <div className="flex items-center gap-3 px-4 py-4">
          <span aria-hidden="true" className="grid h-9 w-9 place-items-center rounded-lg bg-sky-600 font-bold text-white">V</span>
          <div>
            <p className="font-semibold leading-tight">VoxGuard</p>
            <p className="text-xs text-slate-500 dark:text-slate-400">Voice agent SOC console</p>
          </div>
        </div>
        <nav aria-label="Primary" className="flex gap-1 overflow-x-auto px-2 pb-3 md:flex-col md:overflow-visible md:px-3">
          {NAV_ITEMS.map((item) => (
            <NavLink
              key={item.key}
              to={item.path}
              end={item.path === '/'}
              className={({ isActive }) =>
                `whitespace-nowrap rounded-md px-3 py-2 text-sm font-medium ${
                  isActive
                    ? 'bg-sky-600 text-white'
                    : 'text-slate-700 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800'
                }`
              }
            >
              {item.label}
            </NavLink>
          ))}
        </nav>
      </aside>
      <div className="flex min-h-screen flex-1 flex-col md:ml-64">
        <header className="sticky top-0 z-10 flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 bg-slate-100/90 px-4 py-3 backdrop-blur sm:px-6 dark:border-slate-800 dark:bg-slate-950/90">
          <ApiPill state={readiness} />
          <ThemeSelect />
        </header>
        <main className="flex-1 space-y-6 px-4 py-6 sm:px-6 lg:px-8">
          <Outlet context={readiness} />
        </main>
      </div>
    </div>
  );
}
