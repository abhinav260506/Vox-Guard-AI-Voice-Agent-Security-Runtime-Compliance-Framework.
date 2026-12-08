"""Runtime configuration.

Every secret comes from the environment. Settings are validated when the application starts, and
the process refuses to run with a missing, short, placeholder or reused secret (SI-04, TM-27).
Error messages name the setting but never echo its value.
"""

from __future__ import annotations

from enum import StrEnum
from functools import lru_cache
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, ValidationError, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

MIN_SECRET_LENGTH = 32
MIN_DISTINCT_CHARACTERS = 12
PLACEHOLDER_MARKERS = ("change_me", "changeme", "placeholder", "replace_me", "example", "your-")
ALLOWED_LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")

# The .env file lives at the repository root, whichever directory the process starts in.
REPO_ROOT = Path(__file__).resolve().parents[3]
ENV_FILE = REPO_ROOT / ".env"


class Environment(StrEnum):
    DEVELOPMENT = "development"
    TEST = "test"
    PRODUCTION = "production"


class ConfigurationError(ValueError):
    """Configuration is missing, weak or inconsistent. The message never contains a secret value."""


def validate_secret(name: str, secret: SecretStr) -> None:
    raw = secret.get_secret_value()
    if len(raw) < MIN_SECRET_LENGTH:
        raise ConfigurationError(f"{name} must be at least {MIN_SECRET_LENGTH} characters long")
    lowered = raw.lower()
    if any(marker in lowered for marker in PLACEHOLDER_MARKERS):
        raise ConfigurationError(f"{name} contains a placeholder value; generate a real secret")
    if len(set(raw)) < MIN_DISTINCT_CHARACTERS:
        raise ConfigurationError(f"{name} has too little variety to be a secret")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="VOXGUARD_",
        env_file=ENV_FILE,
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # Secure default: production. Development and tests must say so explicitly.
    env: Environment = Environment.PRODUCTION
    log_level: str = "INFO"

    database_url: SecretStr
    redis_url: SecretStr
    opa_url: str = "http://127.0.0.1:8181"
    opa_timeout_ms: int = Field(default=300, ge=10, le=10_000)

    jwt_secret: SecretStr
    hmac_key_pii: SecretStr
    hmac_key_credentials: SecretStr
    access_token_minutes: int = Field(default=15, ge=1, le=60)

    cors_origins: list[str] = Field(default_factory=list)
    docs_enabled: bool = False
    simulator_enabled: bool = False
    speech_enabled: bool = False
    metrics_token: SecretStr | None = None
    hsts_enabled: bool = False

    siem_file_enabled: bool = True
    siem_file_path: Path = Path("reports/siem/events.ndjson")
    siem_hec_enabled: bool = False
    siem_hec_url: str | None = None
    siem_hec_token: SecretStr | None = None

    # Automatic response (app.services.response) and incident alerts (app.services.alerts).
    quarantine_on_critical: bool = True
    quarantine_after_blocks: int = Field(default=3, ge=1, le=1000)
    alert_webhook_url: str | None = None
    alert_webhook_secret: SecretStr | None = None

    # Voice authenticity (app.voice). No detector ships with VoxGuard: without a model file, audio
    # authenticity is reported as unavailable and only the other evidence decides. The thresholds are
    # placeholders until a detector has been evaluated on representative audio (scripts/evaluate_voice.py).
    voice_detector_path: Path | None = None
    voice_detector_output: Literal["logits", "probabilities"] = "logits"
    voice_detector_spoof_index: int = Field(default=1, ge=0, le=63)
    voice_detector_window_seconds: float = Field(default=4.0, ge=0.5, le=30.0)
    voice_step_up_score: float = Field(default=0.5, gt=0.0, lt=1.0)
    voice_restrict_score: float = Field(default=0.9, gt=0.0, le=1.0)
    voice_speaker_match_min: float = Field(default=0.5, ge=0.0, le=1.0)

    retention_message_days: int = Field(default=30, ge=1, le=3650)
    retention_operational_days: int = Field(default=90, ge=1, le=3650)

    rate_limit_login_per_minute: int = Field(default=10, ge=1, le=100_000)
    rate_limit_ingest_per_minute: int = Field(default=600, ge=1, le=10_000_000)
    rate_limit_dashboard_per_minute: int = Field(default=600, ge=1, le=10_000_000)
    max_body_bytes: int = Field(default=262_144, ge=1_024, le=16_777_216)

    @model_validator(mode="after")
    def _check_consistency(self) -> Settings:
        validate_secret("VOXGUARD_JWT_SECRET", self.jwt_secret)
        validate_secret("VOXGUARD_HMAC_KEY_PII", self.hmac_key_pii)
        validate_secret("VOXGUARD_HMAC_KEY_CREDENTIALS", self.hmac_key_credentials)
        distinct = {
            self.jwt_secret.get_secret_value(),
            self.hmac_key_pii.get_secret_value(),
            self.hmac_key_credentials.get_secret_value(),
        }
        if len(distinct) != 3:
            raise ConfigurationError("the JWT secret and both HMAC keys must all be different")
        if self.metrics_token is not None:
            validate_secret("VOXGUARD_METRICS_TOKEN", self.metrics_token)

        database_url = self.database_url.get_secret_value()
        if "CHANGE_ME" in database_url:
            raise ConfigurationError("VOXGUARD_DATABASE_URL still contains the CHANGE_ME placeholder")
        if not database_url.startswith("postgresql+asyncpg://"):
            raise ConfigurationError("VOXGUARD_DATABASE_URL must use the postgresql+asyncpg driver")
        redis_url = self.redis_url.get_secret_value()
        if "CHANGE_ME" in redis_url:
            raise ConfigurationError("VOXGUARD_REDIS_URL still contains the CHANGE_ME placeholder")
        if not redis_url.startswith(("redis://", "rediss://")):
            raise ConfigurationError("VOXGUARD_REDIS_URL must start with redis:// or rediss://")

        opa = urlsplit(self.opa_url)
        if opa.scheme not in ("http", "https") or not opa.hostname:
            raise ConfigurationError("VOXGUARD_OPA_URL must be an http or https URL with a host")

        if self.log_level.upper() not in ALLOWED_LOG_LEVELS:
            raise ConfigurationError("VOXGUARD_LOG_LEVEL is not a recognised logging level")
        self.log_level = self.log_level.upper()

        for origin in self.cors_origins:
            if origin == "*":
                raise ConfigurationError("wildcard CORS origins are not allowed")
            parts = urlsplit(origin)
            if parts.scheme not in ("http", "https") or not parts.hostname or parts.path not in ("", "/"):
                raise ConfigurationError("each CORS origin must be an http or https origin without a path")

        if self.env is Environment.PRODUCTION and self.docs_enabled:
            raise ConfigurationError("API documentation cannot be enabled in production")

        if self.siem_hec_enabled:
            if not self.siem_hec_url or self.siem_hec_token is None:
                raise ConfigurationError("SIEM HEC needs both a URL and a token when enabled")
            validate_secret("VOXGUARD_SIEM_HEC_TOKEN", self.siem_hec_token)
        if self.siem_hec_url:
            hec = urlsplit(self.siem_hec_url)
            if hec.scheme not in ("http", "https") or not hec.hostname:
                raise ConfigurationError("VOXGUARD_SIEM_HEC_URL must be an http or https URL")
            if self.env is Environment.PRODUCTION and hec.scheme != "https":
                raise ConfigurationError("VOXGUARD_SIEM_HEC_URL must use https in production")

        if self.alert_webhook_secret is not None:
            validate_secret("VOXGUARD_ALERT_WEBHOOK_SECRET", self.alert_webhook_secret)
        if self.alert_webhook_url:
            hook = urlsplit(self.alert_webhook_url)
            if hook.scheme not in ("http", "https") or not hook.hostname:
                raise ConfigurationError("VOXGUARD_ALERT_WEBHOOK_URL must be an http or https URL")
            if self.env is Environment.PRODUCTION and hook.scheme != "https":
                raise ConfigurationError("VOXGUARD_ALERT_WEBHOOK_URL must use https in production")
            if self.env is Environment.PRODUCTION and self.alert_webhook_secret is None:
                raise ConfigurationError(
                    "VOXGUARD_ALERT_WEBHOOK_SECRET is required with a webhook in production"
                )

        if self.voice_step_up_score >= self.voice_restrict_score:
            raise ConfigurationError(
                "VOXGUARD_VOICE_STEP_UP_SCORE must be lower than VOXGUARD_VOICE_RESTRICT_SCORE"
            )
        if self.voice_detector_path is not None:
            if self.voice_detector_path.suffix.lower() != ".onnx":
                raise ConfigurationError("VOXGUARD_VOICE_DETECTOR_PATH must be an .onnx file")
            if not self.voice_detector_path.is_file():
                raise ConfigurationError("VOXGUARD_VOICE_DETECTOR_PATH does not name an existing file")
        return self


def describe_settings_error(exc: ValidationError) -> str:
    """What is wrong with the settings, without the values: field names, and for checks that span several
    fields (which have no field name) their message. Those messages are fixed text and name no secret."""
    parts: list[str] = []
    for error in exc.errors():
        if error["loc"]:
            parts.append(".".join(str(part) for part in error["loc"]))
        else:
            parts.append(str(error["msg"]).removeprefix("Value error, "))
    return "; ".join(parts)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Settings for the running process. Read once; tests construct Settings directly."""
    return Settings()  # type: ignore[call-arg]
