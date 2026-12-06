"""Helpers shared by test modules. Values are generated per call; nothing secret is stored."""

from __future__ import annotations

import secrets
from typing import Any


def base_values() -> dict[str, Any]:
    """Valid, freshly generated configuration values (no environment name)."""
    return {
        "database_url": f"postgresql+asyncpg://voxguard_test:{secrets.token_urlsafe(24)}@127.0.0.1:5432/voxguard_test",
        "redis_url": f"redis://:{secrets.token_urlsafe(24)}@127.0.0.1:6379/0",
        "jwt_secret": secrets.token_urlsafe(48),
        "hmac_key_pii": secrets.token_urlsafe(48),
        "hmac_key_credentials": secrets.token_urlsafe(48),
    }
