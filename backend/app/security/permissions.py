"""Role-permission matrix (docs/database_design.md, section 2).

This module is the single definition the backend uses for authorisation decisions. The first migration seeds
the same values into the database, and an integration test fails if the two disagree. Unknown roles and
unknown permissions grant nothing.
"""

from __future__ import annotations

from typing import Final

ADMINISTRATOR: Final = "ADMINISTRATOR"
SECURITY_ANALYST: Final = "SECURITY_ANALYST"
AUDITOR: Final = "AUDITOR"
READ_ONLY_VIEWER: Final = "READ_ONLY_VIEWER"

ROLE_DESCRIPTIONS: Final[dict[str, str]] = {
    ADMINISTRATOR: "Full administration of users, agents, policies, system settings and the audit log",
    SECURITY_ANALYST: "Monitors and investigates sessions and incidents; cannot change policies or users",
    AUDITOR: "Read-only access to policies, transcripts, detections and the audit log",
    READ_ONLY_VIEWER: "Read-only access to monitoring, detections, incidents and analytics",
}

PERMISSION_DESCRIPTIONS: Final[dict[str, str]] = {
    "users:manage": "Create, update and disable users and assign roles",
    "system:write": "Change system settings",
    "system:read": "View system status and configuration",
    "agents:manage": "Register agents and rotate or disable their API keys",
    "policies:read": "View policy versions",
    "policies:write": "Draft and activate policy versions",
    "policies:evaluate": "Run policy evaluations",
    "monitoring:read": "View live monitoring",
    "conversations:read": "View redacted transcripts",
    "detections:read": "View threat and PII detection results",
    "privacy:read": "View PII detection metadata",
    "incidents:read": "View incidents, evidence and comments",
    "incidents:write": "Change incident status, assignment and comments",
    "sessions:release": "Release quarantined sessions",
    "simulator:run": "Run simulated banking scenarios",
    "evaluation:run": "Run the adversarial evaluation",
    "audit:read": "Read and verify the audit log",
    "siem:export": "View and export SIEM events",
    "analytics:read": "View aggregate analytics",
}

ROLE_PERMISSIONS: Final[dict[str, frozenset[str]]] = {
    ADMINISTRATOR: frozenset(PERMISSION_DESCRIPTIONS),
    SECURITY_ANALYST: frozenset(
        {
            "policies:read",
            "policies:evaluate",
            "monitoring:read",
            "conversations:read",
            "detections:read",
            "privacy:read",
            "incidents:read",
            "incidents:write",
            "sessions:release",
            "simulator:run",
            "evaluation:run",
            "siem:export",
            "analytics:read",
            "system:read",
        }
    ),
    AUDITOR: frozenset(
        {
            "policies:read",
            "monitoring:read",
            "conversations:read",
            "detections:read",
            "privacy:read",
            "incidents:read",
            "audit:read",
            "siem:export",
            "analytics:read",
            "system:read",
        }
    ),
    READ_ONLY_VIEWER: frozenset(
        {
            "monitoring:read",
            "detections:read",
            "incidents:read",
            "analytics:read",
            "system:read",
        }
    ),
}


def has_permission(role: str, permission: str) -> bool:
    """Deny by default: an unknown role or permission grants nothing."""
    return permission in ROLE_PERMISSIONS.get(role, frozenset())
