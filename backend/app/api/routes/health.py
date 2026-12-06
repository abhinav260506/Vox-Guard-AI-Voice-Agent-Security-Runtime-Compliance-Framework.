"""Liveness and readiness endpoints.

Liveness never touches a dependency. Readiness checks each dependency and returns 503 when one fails. The
response body names the check and its state only: no connection string, driver message or stack trace reaches
the caller.
"""

from __future__ import annotations

import asyncio
import logging

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from sqlalchemy import text

router = APIRouter(prefix="/health", tags=["health"])
logger = logging.getLogger("voxguard.health")

READINESS_TIMEOUT_SECONDS = 2.0


@router.get("/live", summary="Process liveness. Does not check dependencies.")
async def live() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/ready", summary="Readiness. Checks dependencies; returns 503 when one is unavailable.")
async def ready(request: Request) -> JSONResponse:
    checks = {"database": await _database_check(request)}
    healthy = all(state == "ok" for state in checks.values())
    body = {"status": "ready" if healthy else "not_ready", "checks": checks}
    return JSONResponse(status_code=200 if healthy else 503, content=body)


async def _database_check(request: Request) -> str:
    engine = request.app.state.engine
    try:
        async with asyncio.timeout(READINESS_TIMEOUT_SECONDS):
            async with engine.connect() as connection:
                await connection.execute(text("SELECT 1"))
    except Exception as exc:  # any failure means not ready; only the exception class is logged
        logger.warning(
            "readiness check failed",
            extra={"event": {"check": "database", "error_type": type(exc).__name__}},
        )
        return "unavailable"
    return "ok"
