"""Baseline redaction and keyed fingerprints for stored message text (SI-01)."""

from __future__ import annotations

import re
import secrets

import pytest

from app.privacy.redaction import content_fingerprint, normalise_content, redact_content


def test_luhn_valid_card_number_is_replaced():
    result = redact_content("my card is 4111 1111 1111 1111 thanks")
    assert result.text == "my card is [CARD] thanks"
    assert result.counts == {"CARD": 1}
    assert result.total == 1


def test_card_like_digits_that_fail_the_luhn_check_are_kept():
    text = "reference 1234567890123456 for the claim"
    assert redact_content(text).text == text


def test_full_width_digits_are_folded_before_matching():
    assert redact_content("card ４１１１ １１１１ １１１１ １１１１").text == "card [CARD]"


def test_zero_width_characters_cannot_split_a_card_number():
    assert redact_content("card 4111​ 1111 1111 1111").text == "card [CARD]"


def test_normalisation_removes_zero_width_characters_and_folds_compatibility_forms():
    assert normalise_content("ＡＢＣ​﻿") == "ABC"


def test_email_and_indian_mobile_number_are_replaced():
    result = redact_content("write to asha.rao@example.com or call +91 98765 43210")
    assert result.text == "write to [EMAIL] or call [PHONE]"
    assert result.counts == {"EMAIL": 1, "PHONE": 1}


def test_an_email_with_digits_in_it_is_redacted_as_a_whole():
    assert redact_content("contact 9876543210@example.com today").text == "contact [EMAIL] today"


def test_aadhaar_and_pan_format_identifiers_are_replaced():
    result = redact_content("aadhaar 2345 6789 0124 and pan ABCDE1234F")
    assert result.text == "aadhaar [ID_NUMBER] and pan [ID_NUMBER]"
    assert result.counts == {"ID_NUMBER": 2}


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("my pin is 4321", "my pin is [CREDENTIAL]"),
        ("the cvv: 123", "the cvv: [CREDENTIAL]"),
        ("OTP 556677 please", "OTP [CREDENTIAL] please"),
    ],
)
def test_credentials_given_in_words_lose_their_value(text, expected):
    assert redact_content(text).text == expected


def test_ordinary_sentences_are_left_alone():
    text = "I would like to check my balance today, please."
    result = redact_content(text)
    assert result.text == text
    assert result.total == 0


def test_redaction_is_idempotent():
    once = redact_content("card 4111 1111 1111 1111, mail a@b.io, pin 9999").text
    assert redact_content(once).text == once


def test_the_stored_text_holds_none_of_the_raw_values():
    stored = redact_content("card 4111 1111 1111 1111 and asha@example.com").text
    assert "4111" not in stored
    assert "asha@example.com" not in stored


def test_fingerprint_is_stable_for_one_key_and_changes_with_the_key():
    key = secrets.token_bytes(32)
    first = content_fingerprint("hello [CARD]", key=key)
    assert first == content_fingerprint("hello [CARD]", key=key)
    assert first != content_fingerprint("hello [CARD]", key=secrets.token_bytes(32))
    assert re.fullmatch(r"[0-9a-f]{64}", first)


@pytest.mark.parametrize(
    "text",
    [
        "call 987-654-3210",
        "call 987 654 3210",
        "call 987.654.3210",
        "call +91 987-654-3210",
        "call 09876543210",
    ],
)
def test_a_mobile_number_is_redacted_in_any_grouping(text):
    assert redact_content(text).text == "call [PHONE]"


def test_a_ten_digit_number_inside_a_longer_one_is_not_a_phone():
    assert "[PHONE]" not in redact_content("ref 98765432101234").text


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        # Speech-to-text misheard a 16-digit card as 19 digits: it fails the Luhn check but is still removed.
        ("My card number is 4111111111111111111", "My card number is [NUMBER]"),
        ("card 4111 1111 1111 1111", "card [CARD]"),
        ("the code is 556677", "the code is [NUMBER]"),
        ("account 12345678901 please", "account [NUMBER] please"),
        ("my phone is 987-654-3210", "my phone is [PHONE]"),
    ],
)
def test_long_digit_runs_in_a_transcript_are_removed(text, expected):
    assert redact_content(text, transcript=True).text == expected


@pytest.mark.parametrize(
    "text",
    [
        "Please transfer 50,000 rupees",
        "pay 500000 rupees",
        "pay Rs. 500000 now",
        "pay ₹500000 today",
        "on 08-12-2026 at 10.30",
        "the 2025-2026 statement",
        "amount 12345.67",
    ],
)
def test_amounts_and_dates_in_a_transcript_are_kept(text):
    assert redact_content(text, transcript=True).text == text


def test_typed_reference_numbers_are_still_kept():
    text = "reference 1234567890123456 for the claim"
    assert redact_content(text, transcript=False).text == text
    assert redact_content(text, transcript=True).text == "reference [NUMBER] for the claim"


def test_transcript_redaction_is_idempotent():
    once = redact_content("card 4111111111111111111, phone 987-654-3210", transcript=True).text
    assert redact_content(once, transcript=True).text == once
