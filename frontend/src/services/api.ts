// The only place the dashboard calls the network. Errors become short messages: no response body, driver
// text or stack trace is shown to the user (Phase 12 exit criterion).
export const API_BASE = '/api';
const TIMEOUT_MS = 5000;

export class ApiError extends Error {
  readonly status: number | null;
  constructor(message: string, status: number | null) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

export interface JsonResponse {
  status: number;
  body: unknown;
}

export async function fetchJson(path: string, signal?: AbortSignal): Promise<JsonResponse> {
  const timeout = AbortSignal.timeout(TIMEOUT_MS);
  const combined = signal ? AbortSignal.any([signal, timeout]) : timeout;
  let response: Response;
  try {
    response = await fetch(`${API_BASE}${path}`, {
      headers: { Accept: 'application/json' },
      credentials: 'same-origin',
      cache: 'no-store',
      signal: combined,
    });
  } catch (error) {
    if (signal?.aborted) throw error;
    if (timeout.aborted) throw new ApiError('The API did not respond in time.', null);
    throw new ApiError('The API could not be reached.', null);
  }
  try {
    return { status: response.status, body: await response.json() };
  } catch {
    throw new ApiError(`The API returned HTTP ${response.status} without a readable body.`, response.status);
  }
}

export type CheckState = 'ok' | 'unavailable';
export type Readiness =
  | { kind: 'loading' }
  | { kind: 'ready' | 'not_ready'; checks: Record<string, CheckState>; latencyMs?: number; checkedAt?: string }
  | { kind: 'unreachable'; message: string };

export function parseReadiness(status: number, body: unknown): Readiness {
  if (typeof body === 'object' && body !== null && (status === 200 || status === 503)) {
    const record = body as { status?: unknown; checks?: unknown };
    const checks: Record<string, CheckState> = {};
    if (typeof record.checks === 'object' && record.checks !== null) {
      for (const [name, state] of Object.entries(record.checks)) {
        checks[name] = state === 'ok' ? 'ok' : 'unavailable';
      }
    }
    if (record.status === 'ready' && status === 200) return { kind: 'ready', checks };
    if (record.status === 'not_ready') return { kind: 'not_ready', checks };
  }
  return { kind: 'unreachable', message: `The readiness check returned HTTP ${status}.` };
}

// ---------------------------------------------------------------------------------------------
// Playground calls. The agent API key is passed in by the caller on every call and held only in
// page memory; it is never written to storage, logged or put in a URL.

const AUDIO_TIMEOUT_MS = 60_000;
// Matches VOXGUARD_MAX_BODY_BYTES=1048576 (about 32 s of 16 kHz WAV). A server left at its 262144 default
// refuses larger clips with its own "too large" error, which the page shows.
export const MAX_AUDIO_BYTES = 1_048_576;
export const MAX_MESSAGE_CHARS = 4000; // backend MAX_CONTENT_LENGTH

export interface SessionInfo { id: number; session_ref: string; message_count: number; blocked_count: number }
/** The detector's finding for a flagged message (no message text). */
export interface Threat { category: string; severity: string; confidence: number; rule_ids: string[]; explanation: string }
export interface CheckedMessage {
  id: number; sequence_no: number; role: string; source_type: string; content: string;
  detection_status: string; decision: string; pii_count: number; occurred_at: string;
  threat?: Threat | null;
  /** ACTIVE, or QUARANTINED once this message locked the session (it then accepts no more messages). */
  session_status?: string | null;
  /** Voice authenticity, on audio messages only. */
  voice?: VoiceResult | null;
}

export type VoiceDecision = 'ALLOW' | 'STEP_UP' | 'RESTRICT';
/** Voice authenticity for one audio message. ALLOW means no concern was found, not that identity is verified. */
export interface VoiceResult {
  decision: VoiceDecision; risk_level: string; reasons: string[];
  synthetic_score: number | null; detector: string | null; speaker_match: number | null;
  audio: { duration_s: number; speech_s: number; snr_db: number | null; clipped_ratio: number; issues: string[]; reliable: boolean };
  session_voice_decision: VoiceDecision | null; identity_verified: boolean;
}

export type FeedbackLabel = 'CORRECT' | 'FALSE_POSITIVE' | 'MISSED_THREAT';
export interface FeedbackResult { message_id: number; sequence_no: number; label: FeedbackLabel; category: string | null }
/** An incident VoxGuard opened for this agent (no message text). */
export interface Incident {
  incident_ref: string; session_id: number | null; title: string; summary: string; category: string;
  severity: string; status: string; event_count: number; first_seen_at: string; last_seen_at: string;
}

/** A short, server-written error message, or a generic one. Never a raw body or stack trace. */
export function apiErrorMessage(status: number, body: unknown): string {
  // The server's 401 text ("Authentication is required.") reads as if no key was sent; a key was, and was refused.
  if (status === 401) {
    return 'The API key was not accepted. Check that you copied all of it, or issue a new one with "app.cli.agents rotate".';
  }
  const error = (body as { error?: { message?: unknown } } | null)?.error;
  const message = typeof error?.message === 'string' ? error.message : '';
  if (message && message.length <= 200 && !/[\r\n]|Traceback|\bat\s+\S+\s*\(/.test(message)) return message;
  if (status === 429) return 'Too many requests. Wait a minute and try again.';
  return `The API returned HTTP ${status}.`;
}

async function send<T>(path: string, init: {
  apiKey: string; body?: BodyInit; contentType?: string; timeoutMs?: number; method?: 'GET' | 'POST' | 'PUT';
}): Promise<T> {
  const timeout = AbortSignal.timeout(init.timeoutMs ?? TIMEOUT_MS);
  const headers: Record<string, string> = { Accept: 'application/json', Authorization: `Bearer ${init.apiKey}` };
  if (init.contentType) headers['Content-Type'] = init.contentType;
  let response: Response;
  try {
    response = await fetch(`${API_BASE}${path}`, {
      method: init.method ?? 'POST',
      headers,
      body: init.body,
      credentials: 'omit',
      cache: 'no-store',
      referrerPolicy: 'no-referrer',
      signal: timeout,
    });
  } catch {
    throw new ApiError(timeout.aborted ? 'The API did not respond in time.' : 'The API could not be reached.', null);
  }
  let body: unknown;
  try {
    body = await response.json();
  } catch {
    throw new ApiError(`The API returned HTTP ${response.status} without a readable body.`, response.status);
  }
  if (!response.ok) throw new ApiError(apiErrorMessage(response.status, body), response.status);
  return body as T;
}

export function openSession(apiKey: string, sessionRef: string): Promise<SessionInfo> {
  return send('/v1/sessions', { apiKey, body: JSON.stringify({ session_ref: sessionRef }), contentType: 'application/json' });
}

export function checkMessage(apiKey: string, sessionId: number, role: 'USER' | 'AGENT' | 'TOOL', content: string): Promise<CheckedMessage> {
  return send(`/v1/sessions/${sessionId}/messages`, {
    apiKey, body: JSON.stringify({ role, content }), contentType: 'application/json',
  });
}

export function checkAudio(apiKey: string, sessionId: number, wav: Blob): Promise<CheckedMessage> {
  return send(`/v1/sessions/${sessionId}/audio`, { apiKey, body: wav, contentType: 'audio/wav', timeoutMs: AUDIO_TIMEOUT_MS });
}

/** Label a stored message, for retraining. A new label replaces the previous one. */
export function sendFeedback(apiKey: string, sessionId: number, sequenceNo: number, label: FeedbackLabel): Promise<FeedbackResult> {
  return send(`/v1/sessions/${sessionId}/messages/${sequenceNo}/feedback`, {
    apiKey, method: 'PUT', body: JSON.stringify({ label }), contentType: 'application/json',
  });
}

/** Record the result of a verification the platform ran after a STEP_UP voice decision. */
export function recordStepUp(apiKey: string, sessionId: number, result: 'PASSED' | 'FAILED'): Promise<SessionInfo & { voice_decision: VoiceDecision | null }> {
  return send(`/v1/sessions/${sessionId}/step-up`, { apiKey, body: JSON.stringify({ result }), contentType: 'application/json' });
}

export async function listIncidents(apiKey: string, limit = 20): Promise<Incident[]> {
  const page = await send<{ items: Incident[] }>(`/v1/incidents?limit=${limit}`, { apiKey, method: 'GET' });
  return page.items;
}

export async function getReadiness(signal?: AbortSignal): Promise<Readiness> {
  try {
    const started = performance.now();
    const { status, body } = await fetchJson('/health/ready', signal);
    const result = parseReadiness(status, body);
    if (result.kind === 'ready' || result.kind === 'not_ready') {
      return { ...result, latencyMs: Math.round(performance.now() - started), checkedAt: new Date().toISOString() };
    }
    return result;
  } catch (error) {
    if (signal?.aborted) throw error;
    return { kind: 'unreachable', message: error instanceof ApiError ? error.message : 'The API could not be reached.' };
  }
}
