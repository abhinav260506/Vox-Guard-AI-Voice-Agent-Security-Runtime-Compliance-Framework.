"""Create the local .env file with newly generated secrets, then validate it.

Run once from the repository root, using the backend virtual environment:

    backend\\.venv\\Scripts\\python.exe scripts\\bootstrap_local.py

The file is git-ignored. Secret values are written to it and are never printed. Only the names of the
settings are printed. A second run refuses to overwrite the file unless --force is given. --force generates
new secrets, but the PostgreSQL password is fixed when the data volume is first created, so that volume has
to be removed as well (`docker compose down -v` deletes all local VoxGuard data, so run it only when you
intend to).
"""

from __future__ import annotations

import argparse
import secrets
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
ENV_PATH = REPO_ROOT / ".env"
BACKEND_DIR = REPO_ROOT / "backend"

LOCAL_HOST = "127.0.0.1"
# Non-default host ports, so a PostgreSQL or Redis already running on this machine is never reached by
# mistake.
POSTGRES_HOST_PORT = 5433
REDIS_HOST_PORT = 6380


def build_values() -> dict[str, str]:
    """Generate every secret and return all settings as name/value pairs."""
    owner_password = secrets.token_urlsafe(32)
    app_password = secrets.token_urlsafe(32)
    redis_password = secrets.token_urlsafe(32)
    postgres = f"{LOCAL_HOST}:{POSTGRES_HOST_PORT}"
    return {
        "VOXGUARD_ENV": "development",
        "VOXGUARD_LOG_LEVEL": "INFO",
        "VOXGUARD_OPA_URL": "http://127.0.0.1:8181",
        "VOXGUARD_CORS_ORIGINS": '["http://127.0.0.1:5173"]',
        "VOXGUARD_DATABASE_URL": (
            f"postgresql+asyncpg://voxguard_app:{app_password}@{postgres}/voxguard"
        ),
        "VOXGUARD_MIGRATION_DATABASE_URL": (
            f"postgresql+asyncpg://voxguard:{owner_password}@{postgres}/voxguard"
        ),
        "VOXGUARD_TEST_DATABASE_URL": (
            f"postgresql+asyncpg://voxguard_app:{app_password}@{postgres}/voxguard_test"
        ),
        "VOXGUARD_TEST_MIGRATION_DATABASE_URL": (
            f"postgresql+asyncpg://voxguard:{owner_password}@{postgres}/voxguard_test"
        ),
        "VOXGUARD_REDIS_URL": f"redis://:{redis_password}@{LOCAL_HOST}:{REDIS_HOST_PORT}/0",
        "VOXGUARD_JWT_SECRET": secrets.token_urlsafe(48),
        "VOXGUARD_HMAC_KEY_PII": secrets.token_urlsafe(48),
        "VOXGUARD_HMAC_KEY_CREDENTIALS": secrets.token_urlsafe(48),
        # Read by docker compose and by the PostgreSQL first-start script (deployment/docker-compose.yml).
        "VOXGUARD_POSTGRES_PASSWORD": owner_password,
        "VOXGUARD_APP_DB_PASSWORD": app_password,
        "VOXGUARD_REDIS_PASSWORD": redis_password,
    }


def _import_settings() -> tuple[Any, Any] | None:
    sys.path.insert(0, str(BACKEND_DIR))
    try:
        from app.core.config import Settings
        from app.database.settings import MigrationSettings
    except ImportError:
        return None
    return Settings, MigrationSettings


def _problems(settings_classes: tuple[Any, Any]) -> list[str]:
    """Load the file with the real settings classes. Problems are reported by setting name, never by value."""
    from pydantic import ValidationError

    problems: list[str] = []
    for model in settings_classes:
        try:
            model(_env_file=ENV_PATH)
        except ValidationError as exc:
            for error in exc.errors():
                location = ".".join(str(part) for part in error["loc"]) or model.__name__
                problems.append(f"{location}: {error['msg']}")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Create .env with generated local secrets.")
    parser.add_argument("--force", action="store_true", help="replace an existing .env with new secrets")
    args = parser.parse_args(argv)

    if ENV_PATH.exists() and not args.force:
        print(".env already exists, so nothing was changed. Use --force to replace it with new secrets.")
        return 1

    settings_classes = _import_settings()
    if settings_classes is None:
        print(
            "Run this script with backend\\.venv\\Scripts\\python.exe (the project dependencies are needed)."
        )
        return 2

    values = build_values()
    ENV_PATH.write_text("".join(f"{name}={value}\n" for name, value in values.items()), encoding="utf-8")
    print(f"Wrote {ENV_PATH.name} (git-ignored) with these settings:")
    for name in values:
        print(f"  {name}")

    problems = _problems(settings_classes)
    if problems:
        print("Validation failed:")
        for problem in problems:
            print(f"  {problem}")
        return 2
    print("Validation passed. Secret values were not printed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
