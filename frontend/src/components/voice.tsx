import type { VoiceDecision, VoiceResult } from '../services/api';

const LABEL: Record<VoiceDecision, string> = { ALLOW: 'Allow', STEP_UP: 'Step-up verification', RESTRICT: 'Restrict' };
const TONE: Record<VoiceDecision, string> = {
  ALLOW: 'border-emerald-500/30 text-emerald-700 dark:text-emerald-300',
  STEP_UP: 'border-amber-400/40 text-amber-700 dark:text-amber-300',
  RESTRICT: 'border-[#f0523a]/40 text-[#f0523a]',
};
const MEANING: Record<VoiceDecision, string> = {
  ALLOW: 'No authenticity concern found. This does not verify who is speaking.',
  STEP_UP: 'Verify the caller another way (OTP, call-back, knowledge check) before any sensitive action.',
  RESTRICT: 'Refuse sensitive actions for the rest of the call and hand it to a person.',
};
// Plain-language text for the rule codes in app/voice/risk.py.
const REASON: Record<string, string> = {
  SYNTHETIC_SPEECH_LIKELY: 'The detector scored the voice as likely synthetic.',
  SYNTHETIC_WITH_IMPERSONATION: 'Possibly synthetic voice, together with an impersonation signal.',
  SPEAKER_MISMATCH_WITH_IMPERSONATION: 'The voice did not match the enrolled speaker, and the words suggest impersonation.',
  SYNTHETIC_SPEECH_POSSIBLE: 'The detector scored the voice as possibly synthetic.',
  SPEAKER_MISMATCH: 'The voice did not match the enrolled speaker.',
  AUTHENTICITY_CHECK_FAILED: 'The voice detector failed on this audio.',
  SENSITIVE_REQUEST_UNVERIFIED: 'A sensitive request from a caller not verified in this call.',
  IMPERSONATION_CLAIM: 'The words were flagged as social engineering or impersonation.',
  NO_AUTHENTICITY_CONCERN: 'Nothing in the audio or the words raised a concern.',
  DETECTOR_UNAVAILABLE: 'No synthetic-speech detector is configured, so the audio itself was not judged.',
  CALLER_VERIFIED: 'The caller passed verification earlier in this call.',
  AUDIO_SILENT: 'No speech was found in the audio.',
  AUDIO_TOO_SHORT: 'Too little speech to judge the voice.',
  AUDIO_CLIPPED: 'The audio is clipped.',
  AUDIO_NOISY: 'The audio is too noisy to judge the voice.',
  AUDIO_UNREADABLE: 'The audio could not be read for analysis.',
};

export function VoicePanel({ voice, stepUp, onStepUp }: {
  voice: VoiceResult;
  stepUp?: 'PASSED' | 'FAILED';
  onStepUp?: (result: 'PASSED' | 'FAILED') => void;
}) {
  const a = voice.audio;
  return (
    <div className={`relative mt-3 rounded-2xl border p-3 text-xs ${TONE[voice.decision]}`}>
      <p className="text-[11px] uppercase tracking-wider text-neutral-500">Voice authenticity</p>
      <p className="mt-1 text-sm font-medium">{LABEL[voice.decision]}</p>
      <p className="mt-1 text-neutral-600 dark:text-neutral-400">{MEANING[voice.decision]}</p>
      <ul className="mt-2 list-disc space-y-0.5 pl-4 text-neutral-600 dark:text-neutral-400">
        {voice.reasons.map((r) => <li key={r}>{REASON[r] ?? r}</li>)}
      </ul>
      <p className="mt-2 text-neutral-500">
        Synthetic score {voice.synthetic_score === null ? 'not available' : voice.synthetic_score.toFixed(2)}
        {' · '}speech {a.speech_s.toFixed(1)} s of {a.duration_s.toFixed(1)} s
        {a.snr_db !== null && <> · SNR {a.snr_db.toFixed(0)} dB</>}
        {voice.speaker_match !== null && <> · speaker match {voice.speaker_match.toFixed(2)}</>}
      </p>
      {voice.decision === 'STEP_UP' && onStepUp && !stepUp && (
        <div className="mt-2 flex flex-wrap items-center gap-2 text-neutral-500">
          <span>Record the verification result:</span>
          <button type="button" className="vg-chip hover:bg-neutral-200 dark:hover:bg-white/[0.12]" onClick={() => onStepUp('PASSED')}>Passed</button>
          <button type="button" className="vg-chip hover:bg-neutral-200 dark:hover:bg-white/[0.12]" onClick={() => onStepUp('FAILED')}>Failed</button>
        </div>
      )}
      {stepUp && (
        <p className="mt-2 text-neutral-500">
          Verification {stepUp === 'PASSED' ? 'passed: sensitive requests are allowed for the rest of this call unless the voice is restricted.' : 'failed: the session is now restricted and an incident was opened.'}
        </p>
      )}
    </div>
  );
}
