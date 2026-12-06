import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { NAV_ITEMS } from './navigation';
import { readThemePreference, resolveTheme } from './lib/theme';
import { getReadiness, parseReadiness } from './services/api';
import * as demo from './data/demo';

const SRC = fileURLToPath(new URL('.', import.meta.url));
function sources(dir = SRC): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return sources(path);
    return /\.tsx?$/.test(name) && !name.includes('.test.') ? [path] : [];
  });
}
const rel = (p: string) => relative(SRC, p).replace(/\\/g, '/');

describe('routes', () => {
  it('has the nine Phase 12 pages with unique paths', () => {
    expect(NAV_ITEMS.map((i) => i.label)).toEqual([
      'Overview', 'Live Monitoring', 'Threat Intelligence', 'Prompt Injection Analysis', 'Privacy Violations',
      'Policy Management', 'Incident Management', 'Audit Logs', 'System Configuration',
    ]);
    expect(new Set(NAV_ITEMS.map((i) => i.path)).size).toBe(9);
  });
});

describe('source guards (TM-32, R-16, R-20, ADR-013)', () => {
  const files = sources().map((p) => [rel(p), readFileSync(p, 'utf-8')] as const);
  it('never injects raw HTML or evaluates strings', () => {
    for (const [name, text] of files) {
      expect(text, name).not.toMatch(/dangerouslySetInnerHTML|innerHTML|\beval\(|new Function\(/);
    }
  });
  it('uses localStorage only for the theme preference', () => {
    const users = files.filter(([, t]) => t.includes('localStorage')).map(([n]) => n).sort();
    expect(users).toEqual(['components/AppShell.tsx', 'lib/theme.ts', 'main.tsx']);
    for (const [name, text] of files) expect(text, name).not.toMatch(/localStorage\.setItem\(\s*['"](?!voxguard\.theme)/);
  });
  it('calls fetch only from the API service', () => {
    expect(files.filter(([, t]) => /\bfetch\(/.test(t)).map(([n]) => n)).toEqual(['services/api.ts']);
  });
  it('does not describe scores as probabilities', () => {
    for (const [name, text] of files) expect(text, name).not.toMatch(/probabilit/i);
  });
});

describe('theme', () => {
  it('resolves and reads preferences safely', () => {
    expect(resolveTheme('system', true)).toBe('dark');
    expect(resolveTheme('light', true)).toBe('light');
    expect(readThemePreference({ getItem: () => 'dark' })).toBe('dark');
    expect(readThemePreference({ getItem: () => '<script>' })).toBe('system');
    expect(readThemePreference({ getItem: () => { throw new Error('blocked'); } })).toBe('system');
  });
});

describe('API errors', () => {
  afterEach(() => vi.unstubAllGlobals());
  it('maps readiness responses', () => {
    expect(parseReadiness(200, { status: 'ready', checks: { database: 'ok' } })).toEqual({ kind: 'ready', checks: { database: 'ok' } });
    expect(parseReadiness(503, { status: 'not_ready', checks: { database: 'unavailable' } }).kind).toBe('not_ready');
    expect(parseReadiness(500, { detail: 'Traceback (most recent call last)' })).toEqual({ kind: 'unreachable', message: 'The readiness check returned HTTP 500.' });
  });
  it('shows a short message without stack traces when the network fails', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new Error('connect ECONNREFUSED 127.0.0.1:8000\n    at TCPConnectWrap')));
    const result = await getReadiness();
    expect(result).toEqual({ kind: 'unreachable', message: 'The API could not be reached.' });
  });
  it('does not show a non-JSON error page', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('<html>Error: at proxy</html>', { status: 502 })));
    const result = await getReadiness();
    expect(result).toEqual({ kind: 'unreachable', message: 'The API returned HTTP 502 without a readable body.' });
  });
});

describe('demonstration data', () => {
  it('is deterministic and labelled', () => {
    expect(demo.DEMO_LABEL).toBe('Demonstration data');
    expect(demo.hourly).toHaveLength(24);
    expect(demo.incidents.every((i) => ['OPEN', 'INVESTIGATING', 'RESOLVED', 'FALSE_POSITIVE'].includes(i.status))).toBe(true);
  });
});
