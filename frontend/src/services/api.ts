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
  | { kind: 'ready' | 'not_ready'; checks: Record<string, CheckState> }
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

export async function getReadiness(signal?: AbortSignal): Promise<Readiness> {
  try {
    const { status, body } = await fetchJson('/health/ready', signal);
    return parseReadiness(status, body);
  } catch (error) {
    if (signal?.aborted) throw error;
    return { kind: 'unreachable', message: error instanceof ApiError ? error.message : 'The API could not be reached.' };
  }
}
