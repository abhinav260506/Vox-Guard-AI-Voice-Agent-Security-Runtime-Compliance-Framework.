"""Agent API key format, display prefix and stored digest (AS-4, TM-01)."""

from __future__ import annotations

import re
import secrets

import pytest

from app.services.credentials import (
    DISPLAY_PREFIX_LENGTH,
    KEY_PREFIX,
    digest_api_key,
    generate_api_key,
    is_well_formed,
    issue_api_key,
)


def test_generated_key_has_the_documented_shape():
    key = generate_api_key()
    assert key.startswith(KEY_PREFIX)
    assert len(key) == len(KEY_PREFIX) + 43
    assert is_well_formed(key)


def test_generated_keys_do_not_repeat():
    keys = {generate_api_key() for _ in range(500)}
    assert len(keys) == 500


def test_issued_key_stores_a_prefix_and_a_digest_and_never_the_key_itself():
    hmac_key = secrets.token_bytes(32)
    issued = issue_api_key(hmac_key=hmac_key)
    assert issued.prefix == issued.plaintext[:DISPLAY_PREFIX_LENGTH]
    assert len(issued.prefix) == 12
    assert issued.digest == digest_api_key(issued.plaintext, hmac_key=hmac_key)
    assert re.fullmatch(r"[0-9a-f]{64}", issued.digest)
    assert issued.plaintext != issued.digest


def test_digest_depends_on_the_credentials_key():
    key = generate_api_key()
    assert digest_api_key(key, hmac_key=b"a" * 32) != digest_api_key(key, hmac_key=b"b" * 32)


@pytest.mark.parametrize(
    "candidate",
    [
        "",
        "vgk_",
        "VGK_" + "a" * 43,
        "vgk_" + "a" * 42,
        "vgk_" + "a" * 44,
        "vgk_" + "a" * 42 + "!",
        "vgk_" + "a" * 43 + " ",
        "Bearer " + "a" * 43,
    ],
)
def test_malformed_keys_are_rejected_before_any_lookup(candidate):
    assert not is_well_formed(candidate)
