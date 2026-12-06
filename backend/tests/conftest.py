"""Shared test fixtures.

Secrets are generated for each test with `secrets.token_urlsafe`. Nothing secret is stored in the
repository. Tests also clear inherited VOXGUARD_* variables so that a developer's .env or shell
exports cannot change results.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from typing import Any

import pytest

from app.core.config import Environment, Settings
from tests.support import base_values


@pytest.fixture(autouse=True)
def _isolate_voxguard_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in list(os.environ):
        if key.upper().startswith("VOXGUARD_"):
            monkeypatch.delenv(key, raising=False)


@pytest.fixture
def settings_factory() -> Callable[..., Settings]:
    def build(**overrides: Any) -> Settings:
        values = {"env": Environment.TEST, **base_values(), **overrides}
        return Settings(_env_file=None, **values)  # type: ignore[call-arg]

    return build
