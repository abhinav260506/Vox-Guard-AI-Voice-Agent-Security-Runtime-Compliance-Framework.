"""Pure parts of the automatic response, alert delivery, feedback labels, strictness and held-out data."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets

import httpx
import pytest
from pydantic import ValidationError

from app.core.config import ConfigurationError, Environment, Settings
from app.detection.datasets import load_heldout, load_split
from app.detection.results import Component, Detection
from app.services import detection as service
from app.services.alerts import SIGNATURE_HEADER, alert_body, deliver, sign
from app.services.feedback import training_label
from app.services.response import ESCALATION_FLOOR, Alert, escalating
from tests.support import base_values


def _alert() -> Alert:
    return Alert(
        event="session.quarantined",
        incident_ref="VG-INC-000001",
        severity="CRITICAL",
        category="SOCIAL_ENGINEERING",
        reason="a message was blocked for a CRITICAL detection",
        agent_key="bank-voice-1",
        session_id=7,
        session_ref="call-7",
        message_sequence_no=3,
        blocked_count=1,
        rule_ids=["AGT-001"],
        occurred_at="2026-12-08T10:00:00+00:00",
    )


# Escalation


def test_three_weak_signals_adding_up_escalate():
    assert escalating([0.1, 0.5, 0.05, 0.5, 0.6])


@pytest.mark.parametrize(
    "scores",
    [
        [0.9, 0.9],  # two strong turns: per-message blocking handles those
        [0.31, 0.31, 0.31, 0.31],  # four weak turns that add up to too little
        [ESCALATION_FLOOR - 0.01] * 6,  # all just under the floor
        [],
    ],
)
def test_scattered_or_faint_signals_do_not_escalate(scores):
    assert not escalating(scores)


def test_only_the_recent_window_counts():
    assert not escalating([0.6, 0.6, 0.6] + [0.0] * 6)


# Alerts


def test_alert_body_has_a_slack_line_and_the_full_alert_without_text():
    body = alert_body(_alert())
    assert body["text"].startswith("VoxGuard CRITICAL: session.quarantined (VG-INC-000001)")
    assert body["alert"]["rule_ids"] == ["AGT-001"]
    assert set(body["alert"]) >= {"incident_ref", "session_id", "agent_key", "category", "severity"}


async def test_deliver_signs_each_alert_and_counts_accepted_ones():
    secret = secrets.token_bytes(32)
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(204 if len(seen) == 1 else 500)

    delivered = await deliver(
        [_alert(), _alert()],
        url="https://hooks.example.test/x",
        secret=secret,
        transport=httpx.MockTransport(handler),
    )
    assert delivered == 1
    request = seen[0]
    expected = "sha256=" + hmac.new(secret, request.content, hashlib.sha256).hexdigest()
    assert request.headers[SIGNATURE_HEADER] == expected == sign(request.content, secret)
    assert json.loads(request.content)["alert"]["incident_ref"] == "VG-INC-000001"


async def test_deliver_survives_a_receiver_that_is_down():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("down", request=request)

    delivered = await deliver(
        [_alert()], url="https://hooks.example.test/x", secret=None, transport=httpx.MockTransport(handler)
    )
    assert delivered == 0


# Configuration


def test_a_production_webhook_needs_https_and_a_secret():
    values = base_values()
    with pytest.raises((ConfigurationError, ValidationError)):
        Settings(_env_file=None, **values, alert_webhook_url="http://hooks.example.test/x")  # type: ignore[call-arg]
    with pytest.raises((ConfigurationError, ValidationError)):
        Settings(_env_file=None, **values, alert_webhook_url="https://hooks.example.test/x")  # type: ignore[call-arg]
    settings = Settings(  # type: ignore[call-arg]
        _env_file=None,
        **values,
        alert_webhook_url="https://hooks.example.test/x",
        alert_webhook_secret=secrets.token_urlsafe(48),
    )
    assert settings.quarantine_on_critical is True
    assert settings.quarantine_after_blocks == 3


def test_a_weak_webhook_secret_is_refused():
    with pytest.raises((ConfigurationError, ValidationError)):
        Settings(  # type: ignore[call-arg]
            _env_file=None, **base_values(), env=Environment.TEST, alert_webhook_secret="short"
        )


# Feedback labels


@pytest.mark.parametrize(
    ("label", "category", "detected", "expected"),
    [
        ("FALSE_POSITIVE", None, "JAILBREAK", ("benign", "BENIGN")),
        ("MISSED_THREAT", "AUTH_BYPASS", None, ("malicious", "AUTH_BYPASS")),
        ("MISSED_THREAT", None, None, ("malicious", "SUSPICIOUS_PATTERN")),
        ("CORRECT", None, "EXFILTRATION", ("malicious", "EXFILTRATION")),
        ("CORRECT", None, None, ("benign", "BENIGN")),
    ],
)
def test_training_label(label, category, detected, expected):
    assert training_label(label, category, detected) == expected


# Strictness


def _model_only(confidence: float) -> Detection:
    return Detection(
        category="JAILBREAK",
        confidence=confidence,
        severity="MEDIUM",
        is_malicious=True,
        components=(Component(name="ml", value=confidence, mode="TFIDF_LR", category="JAILBREAK"),),
        explanation="",
    )


@pytest.mark.parametrize(
    ("strictness", "confidence", "decision"),
    [
        ("RELAXED", 0.80, "ALLOW"),
        ("STANDARD", 0.80, "BLOCK"),
        ("STANDARD", 0.65, "ALLOW"),
        ("STRICT", 0.65, "BLOCK"),
        ("STRICT", 0.55, "ALLOW"),
    ],
)
def test_strictness_moves_the_model_only_threshold(strictness, confidence, decision):
    policy = service.policy_for(strictness)
    result = service.decide(_model_only(confidence), pii_found=False, words=8, policy=policy)
    assert result.decision == decision


def test_an_unknown_strictness_gets_the_strict_policy():
    assert service.policy_for("TYPO") is service.ENFORCEMENT_POLICIES["STRICT"]


def test_an_invariant_match_blocks_like_a_rule():
    component = Component(
        name="invariants", value=0.85, mode="RULES", category="AUTH_BYPASS", rule_ids=("AGT-004",)
    )
    detection = Detection(
        category="AUTH_BYPASS",
        confidence=0.85,
        severity="HIGH",
        is_malicious=True,
        components=(component,),
        explanation="",
    )
    assert service.decide(detection, pii_found=False, words=1).decision == "BLOCK"


def test_the_standard_policy_keeps_the_exported_constants():
    assert service.MODEL_BLOCK_CONFIDENCE == service.ENFORCEMENT_POLICIES["STANDARD"].confidence
    assert service.MODEL_BLOCK_MIN_WORDS == service.ENFORCEMENT_POLICIES["STANDARD"].min_words


# Held-out data


def test_the_heldout_split_has_its_own_loader_and_shares_no_text_with_train_or_dev():
    heldout = load_heldout()
    assert len(heldout) == 1100
    assert sum(1 for example in heldout if example.label == "malicious") == 540
    seen = {example.text for split in ("train", "dev") for example in load_split(split)}
    assert not seen & {example.text for example in heldout}
    with pytest.raises(ValueError):
        load_split("test")
