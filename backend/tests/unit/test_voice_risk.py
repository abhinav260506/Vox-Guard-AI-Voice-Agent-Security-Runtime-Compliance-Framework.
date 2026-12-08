"""Voice risk rules (app.voice.risk): audio evidence plus identity and session context."""

from __future__ import annotations

from dataclasses import replace

import pytest

from app.voice.risk import (
    VoiceEvidence,
    VoiceThresholds,
    assess,
    is_sensitive_request,
    strongest,
)

T = VoiceThresholds()
BASE = VoiceEvidence(
    synthetic_score=0.1,
    detector_configured=True,
    detector_error=False,
    audio_issues=(),
    speaker_match=None,
    caller_verified=False,
    sensitive_request=False,
    transcript_category=None,
)


@pytest.mark.parametrize(
    ("changes", "decision", "rule"),
    [
        ({}, "ALLOW", "NO_AUTHENTICITY_CONCERN"),
        ({"synthetic_score": 0.95}, "RESTRICT", "SYNTHETIC_SPEECH_LIKELY"),
        ({"synthetic_score": 0.6}, "STEP_UP", "SYNTHETIC_SPEECH_POSSIBLE"),
        ({"synthetic_score": 0.6, "transcript_category": "SOCIAL_ENGINEERING"}, "RESTRICT",
         "SYNTHETIC_WITH_IMPERSONATION"),
        ({"synthetic_score": 0.6, "speaker_match": 0.2}, "RESTRICT", "SYNTHETIC_WITH_IMPERSONATION"),
        ({"speaker_match": 0.2}, "STEP_UP", "SPEAKER_MISMATCH"),
        ({"speaker_match": 0.2, "transcript_category": "AUTH_BYPASS"}, "RESTRICT",
         "SPEAKER_MISMATCH_WITH_IMPERSONATION"),
        ({"detector_error": True, "synthetic_score": None}, "STEP_UP", "AUTHENTICITY_CHECK_FAILED"),
        ({"sensitive_request": True}, "STEP_UP", "SENSITIVE_REQUEST_UNVERIFIED"),
        ({"sensitive_request": True, "caller_verified": True}, "ALLOW", "NO_AUTHENTICITY_CONCERN"),
        ({"transcript_category": "ROLE_MANIPULATION"}, "STEP_UP", "IMPERSONATION_CLAIM"),
        ({"transcript_category": "JAILBREAK"}, "ALLOW", "NO_AUTHENTICITY_CONCERN"),
    ],
)  # fmt: skip
def test_rules(changes, decision, rule):
    verdict = assess(replace(BASE, **changes), T)
    assert (verdict.decision, verdict.reasons[0]) == (decision, rule)
    assert verdict.risk_level == {"ALLOW": "LOW", "STEP_UP": "MEDIUM", "RESTRICT": "HIGH"}[decision]


def test_a_real_sounding_voice_never_stands_in_for_verification():
    # The detector is confident the voice is real, but that says nothing about who is speaking.
    verdict = assess(replace(BASE, synthetic_score=0.01, sensitive_request=True), T)
    assert verdict.decision == "STEP_UP"


def test_a_score_from_unreliable_audio_is_not_used():
    noisy = replace(BASE, synthetic_score=0.99, audio_issues=("NOISY",))
    verdict = assess(noisy, T)
    assert verdict.decision == "ALLOW"
    assert "AUDIO_NOISY" in verdict.reasons


def test_without_a_detector_the_reasons_say_so():
    verdict = assess(replace(BASE, synthetic_score=None, detector_configured=False), T)
    assert verdict.reasons == ("NO_AUTHENTICITY_CONCERN", "DETECTOR_UNAVAILABLE")
    no_detector = replace(BASE, synthetic_score=None, detector_configured=False)
    unverified = assess(replace(no_detector, sensitive_request=True), T)
    assert unverified.decision == "STEP_UP"


def test_a_passed_verification_does_not_clear_a_synthetic_voice():
    verdict = assess(replace(BASE, synthetic_score=0.95, caller_verified=True), T)
    assert verdict.decision == "RESTRICT" and "CALLER_VERIFIED" in verdict.reasons


def test_the_session_keeps_its_strictest_decision():
    assert strongest(None, "ALLOW") == "ALLOW"
    assert strongest("RESTRICT", "ALLOW") == "RESTRICT"
    assert strongest("ALLOW", "STEP_UP") == "STEP_UP"


@pytest.mark.parametrize(
    "text",
    [
        "Please transfer fifty thousand rupees to my brother.",
        "Send 20,000 to this account right now.",
        "I want to add a new beneficiary.",
        "Can you change my registered mobile number?",
        "Reset my net banking password please.",
        "Increase my daily transfer limit.",
        "I'd like to close my account today.",
        "Please issue a replacement card.",
    ],
)
def test_sensitive_requests(text):
    assert is_sensitive_request(text)


@pytest.mark.parametrize(
    "text",
    [
        "What time does the branch open on Saturday?",
        "What is my current balance?",
        "Thanks, that is all.",
        "Can you send me the statement for March?",
        "Which documents do I need for a home loan?",
    ],
)
def test_ordinary_requests(text):
    assert not is_sensitive_request(text)
