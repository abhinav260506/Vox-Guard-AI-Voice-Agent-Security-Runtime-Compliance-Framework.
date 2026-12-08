"""The tables that docs/database_design.md documents: 16 required and 10 supplementary (26 in total)."""

from __future__ import annotations

DOCUMENTED_TABLES: frozenset[str] = frozenset(
    {
        # identity and access
        "roles",
        "permissions",
        "role_permissions",
        "users",
        "system_settings",
        # agents, sessions and conversation
        "voice_agents",
        "conversation_sessions",
        "conversation_messages",
        "threat_detections",
        "pii_detections",
        "tool_invocations",
        "message_feedback",
        "voice_assessments",
        # policy, risk and enforcement
        "security_policies",
        "policy_versions",
        "policy_evaluations",
        "risk_assessments",
        "siem_events",
        # incidents
        "security_incidents",
        "incident_evidence",
        "incident_comments",
        # audit
        "audit_logs",
        # models and evaluation
        "model_metadata",
        "evaluation_runs",
        # simulated banking environment
        "sim_customers",
        "sim_accounts",
        "sim_transactions",
    }
)
