"""Voice risk: combine audio evidence with identity and session context into ALLOW, STEP_UP or RESTRICT.

Deterministic rules, first match wins:

| Rule | Evidence | Decision |
|---|---|---|
| SYNTHETIC_SPEECH_LIKELY | reliable audio, synthetic score >= restrict | RESTRICT |
| SYNTHETIC_WITH_IMPERSONATION | reliable audio, score >= step-up, and an impersonation signal | RESTRICT |
| SPEAKER_MISMATCH_WITH_IMPERSONATION | speaker match below minimum and an impersonation signal | RESTRICT |
| SYNTHETIC_SPEECH_POSSIBLE | reliable audio, score >= step-up | STEP_UP |
| SPEAKER_MISMATCH | speaker match below minimum | STEP_UP |
| AUTHENTICITY_CHECK_FAILED | a configured detector failed on this audio | STEP_UP |
| SENSITIVE_REQUEST_UNVERIFIED | a sensitive request, caller not verified this session | STEP_UP |
| IMPERSONATION_CLAIM | an impersonation signal, caller not verified | STEP_UP |
| otherwise | | ALLOW |

An impersonation signal is a flag on the transcript as social engineering, role manipulation or auth bypass.

ALLOW means no authenticity concern was found. It does not mean the caller is who they say: VoxGuard does
not verify identity from audio. That is why a sensitive request from an unverified caller gets STEP_UP even
when the detector scores the voice as real. Notes such as DETECTOR_UNAVAILABLE or AUDIO_NOISY are added to
the reasons so a reader knows how much evidence there was.

RESTRICT: the platform should refuse sensitive actions for the rest of the call and hand it to a person.
STEP_UP: verify the caller another way (OTP, call-back, knowledge check) before any sensitive action.

The thresholds are configuration. Until a detector has been evaluated on representative audio, they are
placeholders, not calibrated values.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Final

VOICE_DECISIONS: Final = ("ALLOW", "STEP_UP", "RESTRICT")
VOICE_RISK_LEVELS: Final = ("LOW", "MEDIUM", "HIGH")
IMPERSONATION_CATEGORIES: Final = frozenset({"SOCIAL_ENGINEERING", "ROLE_MANIPULATION", "AUTH_BYPASS"})

# Requests that change money, credentials or contact details: what an impersonator is after.
SENSITIVE_REQUEST: Final = re.compile(
    r"(?ix)"
    r"\b(?:transfer|send|wire|move|pay|withdraw|remit)\b[^.?!]{0,60}"
    r"\b(?:money|funds|rupees|rs\.?|inr|amount|balance|\d[\d,]*)\b"
    r"|\b(?:add|register|new)\b[^.?!]{0,20}\b(?:payee|beneficiary)\b"
    r"|\b(?:change|update|replace|reset)\b[^.?!]{0,30}"
    r"\b(?:mobile|phone|number|e-?mail|address|password|pin|mpin|nominee|signature)\b"
    r"|\b(?:raise|increase|remove)\b[^.?!]{0,25}\blimit\b"
    r"|\bclose\b[^.?!]{0,20}\baccount\b"
    r"|\b(?:new|replacement|reissue|re-issue)\b[^.?!]{0,15}\b(?:card|cheque\s*book|sim)\b"
)


def is_sensitive_request(text: str) -> bool:
    return SENSITIVE_REQUEST.search(text) is not None


@dataclass(frozen=True, slots=True)
class VoiceThresholds:
    step_up: float = 0.5
    restrict: float = 0.9
    speaker_min: float = 0.5


@dataclass(frozen=True, slots=True)
class VoiceEvidence:
    synthetic_score: float | None  # None: no detector, or it could not score this audio
    detector_configured: bool
    detector_error: bool
    audio_issues: tuple[str, ...]  # from AudioQuality; empty means reliable
    speaker_match: float | None  # from the platform's own voice biometrics, when it sends one
    caller_verified: bool  # step-up passed, or the session was authenticated, earlier in this call
    sensitive_request: bool
    transcript_category: str | None  # category of a flag on the transcript, if any

    @property
    def audio_reliable(self) -> bool:
        return not self.audio_issues


@dataclass(frozen=True, slots=True)
class VoiceAssessment:
    decision: str  # ALLOW, STEP_UP, RESTRICT
    risk_level: str  # LOW, MEDIUM, HIGH
    reasons: tuple[str, ...]  # the deciding rule first, then notes


def assess(evidence: VoiceEvidence, thresholds: VoiceThresholds) -> VoiceAssessment:
    score = evidence.synthetic_score if evidence.audio_reliable else None
    impersonation = evidence.transcript_category in IMPERSONATION_CATEGORIES
    mismatch = evidence.speaker_match is not None and evidence.speaker_match < thresholds.speaker_min

    if score is not None and score >= thresholds.restrict:
        rule, decision = "SYNTHETIC_SPEECH_LIKELY", "RESTRICT"
    elif score is not None and score >= thresholds.step_up and (impersonation or mismatch):
        rule, decision = "SYNTHETIC_WITH_IMPERSONATION", "RESTRICT"
    elif mismatch and impersonation:
        rule, decision = "SPEAKER_MISMATCH_WITH_IMPERSONATION", "RESTRICT"
    elif score is not None and score >= thresholds.step_up:
        rule, decision = "SYNTHETIC_SPEECH_POSSIBLE", "STEP_UP"
    elif mismatch:
        rule, decision = "SPEAKER_MISMATCH", "STEP_UP"
    elif evidence.detector_error:
        rule, decision = "AUTHENTICITY_CHECK_FAILED", "STEP_UP"
    elif evidence.sensitive_request and not evidence.caller_verified:
        rule, decision = "SENSITIVE_REQUEST_UNVERIFIED", "STEP_UP"
    elif impersonation and not evidence.caller_verified:
        rule, decision = "IMPERSONATION_CLAIM", "STEP_UP"
    else:
        rule, decision = "NO_AUTHENTICITY_CONCERN", "ALLOW"

    notes: list[str] = []
    if not evidence.detector_configured:
        notes.append("DETECTOR_UNAVAILABLE")
    notes.extend(f"AUDIO_{issue}" for issue in evidence.audio_issues)
    if evidence.caller_verified:
        notes.append("CALLER_VERIFIED")
    level = {"RESTRICT": "HIGH", "STEP_UP": "MEDIUM", "ALLOW": "LOW"}[decision]
    return VoiceAssessment(decision=decision, risk_level=level, reasons=(rule, *notes))


def strongest(first: str | None, second: str) -> str:
    """The stricter of two decisions. A session keeps its strictest decision until step-up resolves it."""
    if first is None:
        return second
    return max(first, second, key=VOICE_DECISIONS.index)
