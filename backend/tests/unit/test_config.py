"""Configuration validation (SI-04, TM-27). Verifies the process refuses unsafe configuration."""

from __future__ import annotations

import secrets

import pytest
from pydantic import ValidationError

from app.core.config import Environment, Settings
from tests.support import base_values


def test_valid_configuration_loads_with_secure_defaults(settings_factory) -> None:
    settings = settings_factory(log_level="debug")
    assert settings.env is Environment.TEST
    assert settings.log_level == "DEBUG"
    assert settings.docs_enabled is False
    assert settings.simulator_enabled is False
    assert settings.speech_enabled is False
    assert settings.cors_origins == []


def test_default_environment_is_production() -> None:
    settings = Settings(_env_file=None, **base_values())  # type: ignore[call-arg]
    assert settings.env is Environment.PRODUCTION


def test_settings_are_read_from_voxguard_environment_variables(monkeypatch) -> None:
    values = base_values()
    monkeypatch.setenv("VOXGUARD_ENV", "test")
    monkeypatch.setenv("VOXGUARD_DATABASE_URL", values["database_url"])
    monkeypatch.setenv("VOXGUARD_REDIS_URL", values["redis_url"])
    monkeypatch.setenv("VOXGUARD_JWT_SECRET", values["jwt_secret"])
    monkeypatch.setenv("VOXGUARD_HMAC_KEY_PII", values["hmac_key_pii"])
    monkeypatch.setenv("VOXGUARD_HMAC_KEY_CREDENTIALS", values["hmac_key_credentials"])
    monkeypatch.setenv("VOXGUARD_CORS_ORIGINS", '["http://127.0.0.1:5173"]')
    settings = Settings(_env_file=None)  # type: ignore[call-arg]
    assert settings.env is Environment.TEST
    assert settings.cors_origins == ["http://127.0.0.1:5173"]


def _error_text(exc: pytest.ExceptionInfo[ValidationError]) -> str:
    return str(exc.value)


def test_short_jwt_secret_is_refused_without_echoing_it(settings_factory) -> None:
    weak = "short-secret-value-1234"
    with pytest.raises(ValidationError) as exc:
        settings_factory(jwt_secret=weak)
    text = _error_text(exc)
    assert "VOXGUARD_JWT_SECRET" in text
    assert "at least 32" in text
    assert weak not in text


def test_placeholder_secret_is_refused(settings_factory) -> None:
    with pytest.raises(ValidationError, match="placeholder"):
        settings_factory(jwt_secret="CHANGE_ME-" + "x1" * 20)


def test_low_variety_secret_is_refused(settings_factory) -> None:
    with pytest.raises(ValidationError, match="variety"):
        settings_factory(jwt_secret="a" * 40)


def test_reused_secret_is_refused(settings_factory) -> None:
    shared = base_values()["jwt_secret"]
    with pytest.raises(ValidationError, match="must all be different"):
        settings_factory(jwt_secret=shared, hmac_key_pii=shared)


def test_database_placeholder_is_refused(settings_factory) -> None:
    with pytest.raises(ValidationError, match="CHANGE_ME"):
        settings_factory(database_url="postgresql+asyncpg://voxguard:CHANGE_ME@localhost/voxguard")


def test_database_requires_asyncpg_driver(settings_factory) -> None:
    with pytest.raises(ValidationError, match="asyncpg"):
        settings_factory(database_url="postgresql://voxguard:x@localhost/voxguard")


def test_wildcard_cors_is_refused(settings_factory) -> None:
    with pytest.raises(ValidationError, match="wildcard"):
        settings_factory(cors_origins=["*"])


def test_cors_origin_with_path_is_refused(settings_factory) -> None:
    with pytest.raises(ValidationError, match="without a path"):
        settings_factory(cors_origins=["http://127.0.0.1:5173/app"])


def test_api_documentation_cannot_be_enabled_in_production(settings_factory) -> None:
    with pytest.raises(ValidationError, match="cannot be enabled in production"):
        settings_factory(env=Environment.PRODUCTION, docs_enabled=True)


def test_hec_url_must_use_https_in_production(settings_factory) -> None:
    with pytest.raises(ValidationError, match="must use https"):
        settings_factory(
            env=Environment.PRODUCTION,
            siem_hec_enabled=True,
            siem_hec_url="http://splunk.internal:8088/services/collector",
            siem_hec_token=secrets.token_urlsafe(32),
        )


def test_hec_needs_url_and_token_when_enabled(settings_factory) -> None:
    with pytest.raises(ValidationError, match="needs both"):
        settings_factory(siem_hec_enabled=True)


def test_invalid_log_level_is_refused(settings_factory) -> None:
    with pytest.raises(ValidationError, match="logging level"):
        settings_factory(log_level="VERBOSE")


def test_opa_url_must_be_http_or_https(settings_factory) -> None:
    with pytest.raises(ValidationError, match="http or https"):
        settings_factory(opa_url="ftp://opa.internal")
