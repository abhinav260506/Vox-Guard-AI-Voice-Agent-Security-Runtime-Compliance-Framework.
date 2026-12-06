"""Request dependencies: agent authentication, the per-agent write limit and the keys used for hashing."""

from __future__ import annotations

from typing import Annotated, Final

from fastapi import Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import UnauthorizedError
from app.database.models.agents import VoiceAgent
from app.database.session import get_session
from app.services.agents import authenticate_agent
from app.services.rate_limit import enforce_rate_limit

_WWW_AUTHENTICATE: Final = {"WWW-Authenticate": "Bearer"}

DbSession = Annotated[AsyncSession, Depends(get_session)]


def _bearer_token(request: Request) -> str:
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    token = token.strip()
    if scheme.lower() != "bearer" or not token:
        raise UnauthorizedError(headers=_WWW_AUTHENTICATE)
    return token


async def require_agent(request: Request, db: DbSession) -> VoiceAgent:
    """Authenticate the caller by its agent API key (Authorization: Bearer vgk_...)."""
    token = _bearer_token(request)
    try:
        return await authenticate_agent(db, api_key=token, hmac_key=credentials_key(request))
    except UnauthorizedError:
        raise UnauthorizedError(headers=_WWW_AUTHENTICATE) from None


AuthenticatedAgent = Annotated[VoiceAgent, Depends(require_agent)]


def credentials_key(request: Request) -> bytes:
    return request.app.state.settings.hmac_key_credentials.get_secret_value().encode("utf-8")


def pii_key(request: Request) -> bytes:
    return request.app.state.settings.hmac_key_pii.get_secret_value().encode("utf-8")


async def enforce_ingest_limit(request: Request, agent: VoiceAgent) -> None:
    """Count one write against the agent's per-minute budget."""
    await enforce_rate_limit(
        request.app.state.redis,
        scope="ingest",
        subject_id=agent.id,
        limit=request.app.state.settings.rate_limit_ingest_per_minute,
    )
