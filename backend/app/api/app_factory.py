"""Application factory: wires settings, logging, the database, error handling, middleware and routers."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from redis.asyncio import Redis

from app import __version__
from app.api.error_handlers import install_error_handlers
from app.api.middleware import RequestContextMiddleware
from app.api.routes import health, incidents, sessions, stream
from app.core.config import Environment, Settings, get_settings
from app.core.logging import configure_logging
from app.database.session import build_engine, build_session_factory
from app.services.detection import load_detection_pipeline
from app.voice.detector import load_model

logger = logging.getLogger("voxguard.app")


@asynccontextmanager
async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings: Settings = app.state.settings
    logger.info(
        "service starting",
        extra={"event": {"environment": settings.env.value, "version": __version__}},
    )
    try:
        yield
    finally:
        await app.state.engine.dispose()
        await app.state.redis.aclose()
        logger.info("service stopping", extra={"event": {"version": __version__}})


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build the API. Pass explicit settings in tests; production reads the environment."""
    settings = settings or get_settings()
    configure_logging(settings.log_level)

    # API documentation is only mounted outside production (also enforced by Settings).
    docs_enabled = settings.docs_enabled and settings.env is not Environment.PRODUCTION
    app = FastAPI(
        title="VoxGuard API",
        version=__version__,
        docs_url="/docs" if docs_enabled else None,
        redoc_url=None,
        openapi_url="/openapi.json" if docs_enabled else None,
        lifespan=_lifespan,
    )
    app.state.settings = settings

    # No connection is opened here. The first request (or the readiness check) opens one.
    engine = build_engine(
        settings.database_url.get_secret_value(),
        null_pool=settings.env is Environment.TEST,
    )
    app.state.engine = engine
    app.state.session_factory = build_session_factory(engine)
    # Created without connecting. Requests that need Redis fail closed when it is unreachable.
    app.state.redis = Redis.from_url(
        settings.redis_url.get_secret_value(),
        socket_connect_timeout=2,
        socket_timeout=2,
        decode_responses=True,
    )

    # The detector model is JSON (no pickle). A missing or invalid model stops startup: the API never
    # accepts messages it cannot inspect (VG-01).
    app.state.detection_pipeline = load_detection_pipeline()
    app.state.voice_model = load_model(
        None if settings.voice_detector_path is None else str(settings.voice_detector_path),
        spoof_index=settings.voice_detector_spoof_index,
        output=settings.voice_detector_output,
    )

    install_error_handlers(app)
    app.add_middleware(
        RequestContextMiddleware,
        max_body_bytes=settings.max_body_bytes,
        hsts=settings.hsts_enabled,
    )
    app.include_router(health.router)
    app.include_router(sessions.router)
    app.include_router(stream.router)
    app.include_router(incidents.router)
    return app
