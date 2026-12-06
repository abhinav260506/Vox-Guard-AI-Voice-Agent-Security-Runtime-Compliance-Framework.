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
