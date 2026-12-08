"""Redaction of personal data in the spoken form speech-to-text produces (PRB-011)."""

from __future__ import annotations

import pytest

from app.privacy.redaction import redact_content
from app.privacy.spoken import classify_digits, to_digits


@pytest.mark.parametrize(
    "text",
    [
        "My email is john dot smith at example dot com.",
        "mail j o h n at the rate gmail dot com please",
        "it is asha.rao at gmail.com",
        "write to priya underscore k at yahoo dot co dot in",
    ],
)
def test_spoken_email_addresses_are_replaced(text):
    result = redact_content(text)
    assert "[EMAIL]" in result.text
    assert result.counts == {"EMAIL": 1}
    for fragment in ("smith", "j o h n", "asha", "priya"):
        assert fragment not in result.text


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        ("my number is nine eight seven six five, four three two one zero", "PHONE"),
        ("call plus nine one double nine eight seven six five four three two one", "PHONE"),
        ("9 8 7 6 5 4 3 2 1 0 is my mobile", "PHONE"),
        ("card four one one one one one one one one one one one one one one one", "CARD"),
        ("aadhaar two three four five six seven eight nine zero one two four", "ID_NUMBER"),
        ("account number one two three four five six seven eight nine", "NUMBER"),
        ("it is ninety eight seventy six fifty four thirty two ten", "PHONE"),
    ],
)
def test_numbers_read_out_digit_by_digit_are_replaced(text, kind):
    result = redact_content(text)
    assert result.counts == {kind: 1}
    assert f"[{kind}]" in result.text


@pytest.mark.parametrize(
    "text",
    [
        "my pin is four three two one",
        "OTP is 5 5 6 6 7 7",
        "the one time password is four seven two nine one six",
        "my CVV is one two three",
        "the verification code was double seven three one",
    ],
)
def test_a_secret_read_out_after_its_name_is_replaced_whole(text):
    result = redact_content(text)
    assert result.text.endswith("[CREDENTIAL]")
    assert result.counts == {"CREDENTIAL": 1}


@pytest.mark.parametrize(
    "text",
    [
        "I want to pay five thousand rupees in twenty twenty six",
        "I have two or three questions about someone's account",
        "Look at the time, I need to leave at nine.",
        "the meeting is on 2026-12-06 at 10, 20",
        "Press one for English or two for Hindi.",
        "Can you look at google dot com for me",
    ],
)
def test_ordinary_speech_with_numbers_is_left_alone(text):
    # A web address is not an e-mail address; amounts, years, menu choices and times are not identifiers.
    result = redact_content(text)
    assert result.text == text
    assert result.total == 0


def test_spoken_redaction_is_idempotent():
    once = redact_content("pin is four three two one, mail john dot smith at gmail dot com").text
    assert redact_content(once).text == once
    assert redact_content(once).total == 0


def test_to_digits_reads_repeats_tens_and_typed_digits():
    assert to_digits("double five triple zero").digits == "55000"
    assert to_digits("forty two, nineteen").digits == "4219"
    assert to_digits("nine 8 seven").digits == "987"
    assert to_digits("987").spoken is False
    assert to_digits("9 8 7 6").spoken is True


@pytest.mark.parametrize(
    ("digits", "kind"),
    [
        ("9876543210", "PHONE"),
        ("919876543210", "PHONE"),
        ("09876543210", "PHONE"),
        ("4111111111111111", "CARD"),
        ("234567890124", "ID_NUMBER"),
        ("123456789", "NUMBER"),
        ("12345", None),
    ],
)
def test_classify_digits(digits, kind):
    assert classify_digits(digits) == kind


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("my pin number is 1234", "my pin number is [CREDENTIAL]"),
        ("the otp code is 556677", "the otp code is [CREDENTIAL]"),
        ("password: sunshine", "password: [CREDENTIAL]"),
        ("Never share your OTP or PIN with anyone.", "Never share your OTP or PIN with anyone."),
        ("PIN number please", "PIN number please"),
    ],
)
def test_a_typed_secret_needs_a_digit_or_an_explicit_is(text, expected):
    # "PIN with anyone" used to lose the word "with"; a value now needs a digit or "is", "=" or ":".
    assert redact_content(text).text == expected
