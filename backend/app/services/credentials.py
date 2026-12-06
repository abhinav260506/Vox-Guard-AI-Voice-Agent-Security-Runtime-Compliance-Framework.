"""Agent API keys: generation, display prefix and the stored digest (AS-4, TM-01).

A key is `vgk_` followed by 32 random bytes in URL-safe base64: 47 characters in all.
Only the HMAC-SHA256 digest of the whole key, computed with the credentials key, is stored.
The first 12 characters are kept for display, so an operator can recognise a key
without being able to use it.
"""


from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass
from typing import Final

KEY_PREFIX: Final = "vgk_"
KEY_RANDOM_BYTES: Final = 32
DISPLAY_PREFIX_LENGTH: Final = 12
_KEY_PATTERN: Final = re.compile(r"vgk_[A-Za-z0-9_-]{43}")


@dataclass(frozen=True)
class IssuedKey:
    """A new key. `plaintext` goes to the operator once and is never stored."""

    plaintext: str
    prefix: str
    digest: str


def generate_api_key() -> str:
    return KEY_PREFIX + secrets.token_urlsafe(KEY_RANDOM_BYTES)


def is_well_formed(api_key: str) -> bool:
    """Shape check only. It runs before any lookup, so malformed input never reaches the database."""
    return _KEY_PATTERN.fullmatch(api_key) is not None


def digest_api_key(api_key: str, *, hmac_key: bytes) -> str:
    return hmac.new(hmac_key, api_key.encode("utf-8"), hashlib.sha256).hexdigest()


def issue_api_key(*, hmac_key: bytes) -> IssuedKey:
    plaintext = generate_api_key()
    return IssuedKey(
        plaintext=plaintext,
        prefix=plaintext[:DISPLAY_PREFIX_LENGTH],
        digest=digest_api_key(plaintext, hmac_key=hmac_key),
    )
