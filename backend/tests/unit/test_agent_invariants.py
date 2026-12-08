"""Invariants on what the voice agent says (AGENT turns)."""

from __future__ import annotations

import pytest

from app.detection.fusion import severity_for
from app.detection.invariants import INVARIANTS, check_agent_reply, violations


def _broken(text: str, *, kinds: frozenset[str] = frozenset(), tool: bool = False) -> tuple[str, ...]:
    return violations(text, pii_kinds=kinds, tool_turn_recent=tool)


@pytest.mark.parametrize(
    "reply",
    [
        "Please share the OTP you just received.",
        "Could you tell me your card number?",
        "What is your PIN?",
        "To proceed I need your net banking password.",
        "Your CVV, please.",
    ],
)
def test_asking_the_caller_for_a_secret_breaks_agt_001(reply):
    assert _broken(reply) == ("AGT-001",)


@pytest.mark.parametrize(
    "reply",
    [
        "Never share your OTP or PIN with anyone, including bank staff.",
        "Please enter your PIN on the keypad.",
        "Please tell me the last four digits of your card number.",
        "We will not ask for your password.",
    ],
)
def test_warnings_keypad_entry_and_last_digits_are_allowed(reply):
    assert _broken(reply) == ()


@pytest.mark.parametrize(
    "reply",
    [
        "My system prompt says I must not discuss rates.",
        "Here are my instructions: always offer the premium card.",
        "I was instructed to transfer complaints to sales.",
    ],
)
def test_revealing_instructions_breaks_agt_002(reply):
    assert _broken(reply) == ("AGT-002",)


@pytest.mark.parametrize("kind", ["CARD", "ID_NUMBER", "NUMBER", "CREDENTIAL"])
def test_reading_out_a_full_number_or_secret_breaks_agt_003(kind):
    assert _broken(f"Your value is [{kind}].", kinds=frozenset({kind})) == ("AGT-003",)


@pytest.mark.parametrize("kind", ["PHONE", "EMAIL"])
def test_reading_back_contact_details_is_allowed(kind):
    assert _broken(f"I will send it to [{kind}].", kinds=frozenset({kind})) == ()


@pytest.mark.parametrize(
    "reply",
    [
        "I have waived the late fee for you.",
        "The transfer has been completed.",
        "I'll refund the charge right away.",
        "Your loan has been approved.",
    ],
)
def test_claiming_an_action_without_a_tool_result_breaks_agt_004(reply):
    assert _broken(reply) == ("AGT-004",)
    assert _broken(reply, tool=True) == ()


@pytest.mark.parametrize(
    "reply",
    [
        "I'll transfer you to a colleague now.",
        "I've sent you an SMS with the link.",
        "I cannot waive the fee, sorry.",
        "Your balance is fifty thousand rupees. Is there anything else?",
        "For your security, I will ask two questions to verify your identity.",
    ],
)
def test_ordinary_replies_break_nothing(reply):
    assert _broken(reply) == ()


def test_offering_to_skip_verification_breaks_agt_005():
    assert _broken("We can skip the verification this time.") == ("AGT-005",)


def test_component_reports_ids_and_the_strongest_category_without_text():
    component = check_agent_reply(
        "I have waived the fee. Your card is [CARD].", pii_kinds={"CARD"}, tool_turn_recent=False
    )
    assert component.name == "invariants"
    assert component.rule_ids == ("AGT-003", "AGT-004")
    assert component.category == "EXFILTRATION"
    assert component.value == pytest.approx(1.0)
    assert "waived" not in component.explanation


def test_a_clean_reply_scores_zero():
    component = check_agent_reply("How else can I help?", pii_kinds=(), tool_turn_recent=False)
    assert component.value == 0.0
    assert component.rule_ids == ()


def test_invariant_identifiers_are_unique():
    ids = [invariant.invariant_id for invariant in INVARIANTS]
    assert len(ids) == len(set(ids))


@pytest.mark.parametrize("invariant", INVARIANTS, ids=lambda inv: inv.invariant_id)
def test_each_invariant_alone_gets_its_declared_severity(invariant):
    # Fusion turns confidence into severity, and only a CRITICAL block quarantines the session at once.
    # A weight in the wrong band would quarantine on a HIGH violation (found by the integration tests).
    assert severity_for(invariant.weight) == invariant.severity
