import type { CheckedMessage } from '../services/api';

export type VerdictTitle = 'Legitimate' | 'Suspicious' | 'Not valid';
export interface Verdict { valid: boolean; title: VerdictTitle; detail: string }

const words = (category: string) => category.replace(/_/g, ' ').toLowerCase();

/**
 * Plain-language report for a checked message.
 * - Not valid: blocked, or not explicitly allowed.
 * - Suspicious: flagged at medium severity or above but not blocked (recorded for an analyst).
 * - Legitimate: allowed with no flag, or with only a weak (low-severity) signal, which is mentioned.
 */
export function verdictFor(m: Pick<CheckedMessage, 'decision' | 'detection_status' | 'pii_count' | 'threat'>): Verdict {
  if (m.detection_status !== 'OK') {
    return { valid: false, title: 'Not valid', detail: 'The message could not be analysed, so it was blocked (fail closed).' };
  }
  const t = m.threat ?? null;
  const found = t ? `${words(t.category)} detected (${t.severity.toLowerCase()} severity, confidence ${t.confidence.toFixed(2)})` : '';
  if (m.decision === 'BLOCK') {
    return { valid: false, title: 'Not valid', detail: `${t ? `Blocked: ${found}.` : 'Blocked.'} The voice agent must not act on it.` };
  }
  if (m.decision !== 'ALLOW' && m.decision !== 'REDACT') {
    return { valid: false, title: 'Not valid', detail: 'The message was not allowed. The voice agent must not act on it.' };
  }
  if (t && t.severity !== 'LOW') {
    return {
      valid: false, title: 'Suspicious',
      detail: `Suspicious: ${found}. Not blocked, because the message is very short or the detector is not sure enough; `
        + 'it is recorded for an analyst to review.',
    };
  }
  const pii = m.decision === 'REDACT'
    ? ` ${m.pii_count} piece${m.pii_count === 1 ? '' : 's'} of personal data removed before storage.` : '';
  const weak = t ? ` A weak signal (${found}) was recorded for analysts.` : '';
  return { valid: true, title: 'Legitimate', detail: `No threat found.${pii}${weak}${pii || weak ? '' : ' The voice agent may act on this message.'}` };
}
