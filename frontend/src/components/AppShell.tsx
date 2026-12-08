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
    loading: ['Checking API…', 'bg-neutral-400'],
    ready: ['API ready', 'bg-emerald-400'],
    not_ready: ['API not ready', 'bg-amber-400'],
    unreachable: ['API unreachable', 'bg-red-500'],
  } as const;
  const [text, dot] = map[state.kind];
  const title = state.kind === 'unreachable' ? state.message : 'GET /health/ready';
  return (
    <span role="status" title={title} className="inline-flex items-center gap-2 rounded-full border border-neutral-200 px-3 py-1.5 text-xs text-neutral-700 dark:border-white/10 dark:bg-white/[0.04] dark:text-neutral-300">
      <span aria-hidden="true" className={`h-2 w-2 rounded-full ${dot} ${state.kind === 'ready' ? 'shadow-[0_0_8px_2px_rgba(52,211,153,0.5)]' : ''}`} />{text}
    </span>
  );
}

const SHORT_LABEL: Record<string, string> = {
  overview: 'Overview', playground: 'Playground', live: 'Live', threats: 'Threats', injection: 'Injection', privacy: 'Privacy',
  policies: 'Policies', incidents: 'Cases', audit: 'Audit', config: 'System',
};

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
    <label className="flex items-center gap-2 text-xs text-neutral-500">
      <span className="sr-only">Theme</span>
      <select
        value={preference}
        onChange={(e) => {
          const next = e.target.value as ThemePreference;
          writeThemePreference(window.localStorage, next);
          setPreference(next);
        }}
        aria-label="Theme"
        className="rounded-full border border-neutral-200 bg-white px-3 py-1.5 text-xs text-neutral-800 dark:border-white/10 dark:bg-neutral-900 dark:text-neutral-200"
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
    <div className="min-h-screen">
      <header className="sticky top-0 z-20 border-b border-neutral-200 bg-neutral-100/80 backdrop-blur-xl dark:border-white/[0.06] dark:bg-black/60">
        <div className="mx-auto flex max-w-[1600px] flex-wrap items-center gap-3 px-4 py-3 sm:px-6 lg:flex-nowrap lg:px-8">
          <div className="flex items-center gap-3">
            <span aria-hidden="true" className="grid h-9 w-9 place-items-center rounded-xl bg-neutral-900 text-lg font-black text-white dark:bg-white dark:text-black">V</span>
            <div className="leading-tight">
              <p className="text-sm font-semibold tracking-wide">VOXGUARD</p>
              <p className="text-[11px] text-neutral-500">Voice agent SOC</p>
            </div>
          </div>
          <nav aria-label="Primary" className="vg-noscroll order-3 w-full overflow-x-auto lg:order-none lg:mx-auto lg:w-auto">
            <div className="flex w-max gap-1 rounded-full border border-neutral-200 bg-white p-1 dark:border-white/[0.08] dark:bg-white/[0.03]">
              {NAV_ITEMS.map((item) => (
                <NavLink
                  key={item.key}
                  to={item.path}
                  end={item.path === '/'}
                  title={item.label}
                  className={({ isActive }) =>
                    `whitespace-nowrap rounded-full px-4 py-1.5 text-[13px] transition ${
                      isActive
                        ? 'bg-neutral-900 font-medium text-white shadow dark:bg-white dark:text-black'
                        : 'text-neutral-500 hover:text-neutral-900 dark:text-neutral-400 dark:hover:text-white'
                    }`
                  }
                >
                  {SHORT_LABEL[item.key]}
                </NavLink>
              ))}
            </div>
          </nav>
          <div className="ml-auto flex items-center gap-2 lg:ml-0">
            <ApiPill state={readiness} />
            <ThemeSelect />
          </div>
        </div>
      </header>
      <main className="mx-auto max-w-[1600px] space-y-5 px-4 py-6 sm:px-6 lg:px-8">
        <Outlet context={readiness} />
      </main>
    </div>
  );
}
