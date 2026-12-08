"""Incidents opened by the automatic response (app.services.response), for the calling agent only.

An agent sees the incidents on its own sessions. Analyst-wide views arrive with user accounts (Phase 7).
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Query
from sqlalchemy import select

from app.api.deps import AuthenticatedAgent, DbSession
from app.database.models.incidents import SecurityIncident
from app.schemas.conversations import IncidentOut, IncidentPage

router = APIRouter(prefix="/v1/incidents", tags=["incidents"])

Limit = Annotated[int, Query(ge=1, le=200)]


@router.get("", response_model=IncidentPage, summary="This agent's incidents, most recent first.")
async def list_incidents(db: DbSession, agent: AuthenticatedAgent, limit: Limit = 50) -> IncidentPage:
    rows = (
        await db.scalars(
            select(SecurityIncident)
            .where(SecurityIncident.agent_id == agent.id)
            .order_by(SecurityIncident.last_seen_at.desc(), SecurityIncident.id.desc())
            .limit(limit)
        )
    ).all()
    return IncidentPage(
        items=[
            IncidentOut(
                incident_ref=row.incident_ref,
                session_id=row.session_id,
                title=row.title,
                summary=row.summary,
                category=row.category,
                severity=row.severity,
                status=row.status,
                event_count=row.event_count,
                first_seen_at=row.first_seen_at,
                last_seen_at=row.last_seen_at,
            )
            for row in rows
        ]
    )
