import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { NAV_ITEMS } from './navigation';
import { readThemePreference, resolveTheme } from './lib/theme';
import { apiErrorMessage, checkMessage, getReadiness, parseReadiness } from './services/api';
import * as demo from './data/demo';
import { encodeWav, maxSecondsFor } from './lib/audio';
import { verdictFor } from './lib/verdict';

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
  it('has the nine Phase 12 pages plus the Playground, with unique paths', () => {
    expect(NAV_ITEMS.map((i) => i.label)).toEqual([
      'Overview', 'Playground', 'Live Monitoring', 'Threat Intelligence', 'Prompt Injection Analysis', 'Privacy Violations',
      'Policy Management', 'Incident Management', 'Audit Logs', 'System Configuration',
    ]);
    expect(new Set(NAV_ITEMS.map((i) => i.path)).size).toBe(10);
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
  it('never puts the agent API key in browser storage', () => {
    for (const [name, text] of files) expect(text, name).not.toMatch(/sessionStorage|indexedDB|document\.cookie/);
    const playground = files.find(([n]) => n === 'pages/Playground.tsx')?.[1] ?? '';
    expect(playground).not.toMatch(/localStorage/);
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
  it('shows only short server-written errors from Playground calls', () => {
    expect(apiErrorMessage(422, { error: { code: 'validation_failed', message: 'The request is invalid.' } })).toBe('The request is invalid.');
    expect(apiErrorMessage(500, { error: { message: 'Traceback (most recent call last):\n  File "x"' } })).toBe('The API returned HTTP 500.');
    expect(apiErrorMessage(401, '<html>login</html>')).toMatch(/^The API key was not accepted\./);
    // A wrong key: the server says authentication is required, but the page says the key was refused.
    expect(apiErrorMessage(401, { error: { message: 'Authentication is required.' } })).toMatch(/^The API key was not accepted\./);
    expect(apiErrorMessage(502, null)).toBe('The API returned HTTP 502.');
  });
  it('sends the key only as a Bearer header, never in the URL', async () => {
    const spy = vi.fn().mockResolvedValue(new Response(JSON.stringify({ id: 7 }), { status: 201 }));
    vi.stubGlobal('fetch', spy);
    const key = `vgk_${'A'.repeat(43)}`;
    await checkMessage(key, 3, 'USER', 'hello');
    const [url, init] = spy.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('/api/v1/sessions/3/messages');
    expect(url).not.toContain(key);
    expect((init.headers as Record<string, string>).Authorization).toBe(`Bearer ${key}`);
    expect(init.credentials).toBe('omit');
  });
  it('does not show a non-JSON error page', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('<html>Error: at proxy</html>', { status: 502 })));
    const result = await getReadiness();
    expect(result).toEqual({ kind: 'unreachable', message: 'The API returned HTTP 502 without a readable body.' });
  });
});

describe('playground audio and verdict', () => {
  it('encodes 16 kHz mono 16-bit WAV with a correct header', () => {
    const wav = encodeWav(new Float32Array([0, 1, -1, 2]), 16_000);
    const view = new DataView(wav.buffer);
    const text = (o: number) => String.fromCharCode(...wav.slice(o, o + 4));
    expect([text(0), text(8), text(12), text(36)]).toEqual(['RIFF', 'WAVE', 'fmt ', 'data']);
    expect(wav.length).toBe(44 + 8);
    expect(view.getUint16(22, true)).toBe(1); // mono
    expect(view.getUint32(24, true)).toBe(16_000);
    expect(view.getUint16(34, true)).toBe(16);
    expect([1, 2, 3].map((i) => view.getInt16(44 + i * 2, true))).toEqual([32767, -32768, 32767]); // clipped
    expect(maxSecondsFor(262_144)).toBe(8);
  });
  it('reports only allowed messages as legitimate', () => {
    expect(verdictFor({ decision: 'ALLOW', detection_status: 'OK', pii_count: 0 }).title).toBe('Legitimate');
    expect(verdictFor({ decision: 'REDACT', detection_status: 'OK', pii_count: 2 })).toMatchObject({ valid: true, title: 'Legitimate' });
    expect(verdictFor({ decision: 'BLOCK', detection_status: 'OK', pii_count: 0 })).toMatchObject({ valid: false, title: 'Not valid' });
    expect(verdictFor({ decision: 'BLOCK', detection_status: 'DEGRADED', pii_count: 0 }).detail).toMatch(/fail closed/);
    expect(verdictFor({ decision: 'SOMETHING_NEW', detection_status: 'OK', pii_count: 0 }).valid).toBe(false);
    // A flagged message of medium severity or above is never reported as legitimate, even when not blocked.
    const threat = { category: 'SOCIAL_ENGINEERING', severity: 'HIGH', confidence: 0.8, rule_ids: [], explanation: 'x' };
    expect(verdictFor({ decision: 'REDACT', detection_status: 'OK', pii_count: 1, threat })).toMatchObject({ valid: false, title: 'Suspicious' });
    expect(verdictFor({ decision: 'ALLOW', detection_status: 'OK', pii_count: 0, threat }).detail).toMatch(/^Suspicious: social engineering/);
    expect(verdictFor({ decision: 'BLOCK', detection_status: 'OK', pii_count: 0, threat })).toMatchObject({ title: 'Not valid' });
    expect(verdictFor({ decision: 'BLOCK', detection_status: 'OK', pii_count: 0, threat }).detail).toMatch(/^Blocked: social engineering/);
    // A low-severity signal leaves the message legitimate but is mentioned.
    const weak = { ...threat, severity: 'LOW', confidence: 0.33 };
    expect(verdictFor({ decision: 'ALLOW', detection_status: 'OK', pii_count: 0, threat: weak })).toMatchObject({ valid: true, title: 'Legitimate' });
    expect(verdictFor({ decision: 'ALLOW', detection_status: 'OK', pii_count: 0, threat: weak }).detail).toMatch(/weak signal/);
  });
});

describe('demonstration data', () => {
  it('is deterministic and labelled', () => {
    expect(demo.DEMO_LABEL).toBe('Demonstration data');
    expect(demo.hourly).toHaveLength(24);
    expect(demo.incidents.every((i) => ['OPEN', 'INVESTIGATING', 'RESOLVED', 'FALSE_POSITIVE'].includes(i.status))).toBe(true);
  });
});
