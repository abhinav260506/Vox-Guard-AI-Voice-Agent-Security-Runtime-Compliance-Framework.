"""Settings for database tooling (migrations).

Kept apart from the API settings, so that running a migration does not require the JWT and HMAC secrets.
"""

from __future__ import annotations

from pydantic import SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.core.config import ENV_FILE, ConfigurationError


class MigrationSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="VOXGUARD_",
        env_file=ENV_FILE,
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    migration_database_url: SecretStr

    @model_validator(mode="after")
    def _check_url(self) -> MigrationSettings:
        raw = self.migration_database_url.get_secret_value()
        if "CHANGE_ME" in raw:
            raise ConfigurationError(
                "VOXGUARD_MIGRATION_DATABASE_URL still contains the CHANGE_ME placeholder"
            )
        if not raw.startswith("postgresql+asyncpg://"):
            raise ConfigurationError("VOXGUARD_MIGRATION_DATABASE_URL must use the postgresql+asyncpg driver")
        return self
