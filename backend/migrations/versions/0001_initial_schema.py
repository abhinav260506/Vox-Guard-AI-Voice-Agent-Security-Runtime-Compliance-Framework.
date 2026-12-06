"""initial schema

Revision ID: 0001
Revises: 
Create Date: 2026-12-06 13:14:51.377837

"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = '0001'
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


# Seed values are frozen in this file on purpose. A later change to app/security/permissions.py must not rewrite
# history, and tests/integration/test_seed_data.py fails when the database and that module disagree.
ROLE_SEED = (
    ("ADMINISTRATOR", "Full administration of users, agents, policies, system settings and the audit log"),
    ("SECURITY_ANALYST", "Monitors and investigates sessions and incidents; cannot change policies or users"),
    ("AUDITOR", "Read-only access to policies, transcripts, detections and the audit log"),
    ("READ_ONLY_VIEWER", "Read-only access to monitoring, detections, incidents and analytics"),
)

PERMISSION_SEED = (
    ("users:manage", "Create, update and disable users and assign roles"),
    ("system:write", "Change system settings"),
    ("system:read", "View system status and configuration"),
    ("agents:manage", "Register agents and rotate or disable their API keys"),
    ("policies:read", "View policy versions"),
    ("policies:write", "Draft and activate policy versions"),
    ("policies:evaluate", "Run policy evaluations"),
    ("monitoring:read", "View live monitoring"),
    ("conversations:read", "View redacted transcripts"),
    ("detections:read", "View threat and PII detection results"),
    ("privacy:read", "View PII detection metadata"),
    ("incidents:read", "View incidents, evidence and comments"),
    ("incidents:write", "Change incident status, assignment and comments"),
    ("sessions:release", "Release quarantined sessions"),
    ("simulator:run", "Run simulated banking scenarios"),
    ("evaluation:run", "Run the adversarial evaluation"),
    ("audit:read", "Read and verify the audit log"),
    ("siem:export", "View and export SIEM events"),
    ("analytics:read", "View aggregate analytics"),
)

ROLE_PERMISSION_SEED = (
    (
        "ADMINISTRATOR",
        (
            "users:manage", "system:write", "system:read", "agents:manage", "policies:read",
            "policies:write", "policies:evaluate", "monitoring:read", "conversations:read",
            "detections:read", "privacy:read", "incidents:read", "incidents:write", "sessions:release",
            "simulator:run", "evaluation:run", "audit:read", "siem:export", "analytics:read",
        ),
    ),
    (
        "SECURITY_ANALYST",
        (
            "policies:read", "policies:evaluate", "monitoring:read", "conversations:read",
            "detections:read", "privacy:read", "incidents:read", "incidents:write", "sessions:release",
            "simulator:run", "evaluation:run", "siem:export", "analytics:read", "system:read",
        ),
    ),
    (
        "AUDITOR",
        (
            "policies:read", "monitoring:read", "conversations:read", "detections:read", "privacy:read",
            "incidents:read", "audit:read", "siem:export", "analytics:read", "system:read",
        ),
    ),
    (
        "READ_ONLY_VIEWER",
        ("monitoring:read", "detections:read", "incidents:read", "analytics:read", "system:read"),
    ),
)

POLICY_SEED = (
    ("authentication", "Authentication", "Rego package authentication: agent and operator identity checks"),
    ("privacy", "Privacy", "Rego package privacy: personal data handling and redaction checks"),
    ("authorization", "Authorisation", "Rego package authorization: checks on sensitive actions by role"),
    ("tool_execution", "Tool execution", "Rego package tool_execution: checks on tool calls before they run"),
    ("decision", "Decision", "Rego package decision: combines the invariant packages into one result"),
)


def _seed_roles_permissions_and_policies() -> None:
    roles = sa.table("roles", sa.column("name", sa.String), sa.column("description", sa.String))
    permissions = sa.table("permissions", sa.column("code", sa.String), sa.column("description", sa.String))
    role_permissions = sa.table(
        "role_permissions", sa.column("role_id", sa.Integer), sa.column("permission_id", sa.Integer)
    )
    security_policies = sa.table(
        "security_policies",
        sa.column("policy_key", sa.String),
        sa.column("name", sa.String),
        sa.column("description", sa.String),
        sa.column("mandatory", sa.Boolean),
    )
    op.bulk_insert(roles, [{"name": name, "description": text} for name, text in ROLE_SEED])
    op.bulk_insert(permissions, [{"code": code, "description": text} for code, text in PERMISSION_SEED])

    bind = op.get_bind()
    role_ids = dict(bind.execute(sa.text("SELECT name, id FROM roles")).all())
    permission_ids = dict(bind.execute(sa.text("SELECT code, id FROM permissions")).all())
    op.bulk_insert(
        role_permissions,
        [
            {"role_id": role_ids[role], "permission_id": permission_ids[code]}
            for role, codes in ROLE_PERMISSION_SEED
            for code in codes
        ],
    )
    op.bulk_insert(
        security_policies,
        [
            {"policy_key": key, "name": name, "description": text, "mandatory": True}
            for key, name, text in POLICY_SEED
        ],
    )


def _enforce_audit_append_only() -> None:
    # SI-05. TRUNCATE does not fire row-level triggers, so it needs its own statement-level trigger.
    op.execute(
        """
        CREATE FUNCTION voxguard_reject_audit_mutation() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'audit_logs is append-only (SI-05)';
        END;
        $$
        """
    )
    op.execute(
        "CREATE TRIGGER audit_logs_no_update_delete BEFORE UPDATE OR DELETE ON audit_logs "
        "FOR EACH ROW EXECUTE FUNCTION voxguard_reject_audit_mutation()"
    )
    op.execute(
        "CREATE TRIGGER audit_logs_no_truncate BEFORE TRUNCATE ON audit_logs "
        "FOR EACH STATEMENT EXECUTE FUNCTION voxguard_reject_audit_mutation()"
    )


def _grant_application_role_privileges() -> None:
    # A single DO statement, which the asyncpg driver accepts. Skipped when the application role does not exist.
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'voxguard_app') THEN
                GRANT USAGE ON SCHEMA public TO voxguard_app;
                GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO voxguard_app;
                GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO voxguard_app;
                ALTER DEFAULT PRIVILEGES IN SCHEMA public
                    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO voxguard_app;
                ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO voxguard_app;
                REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM voxguard_app;
                REVOKE ALL ON alembic_version FROM voxguard_app;
            END IF;
        END
        $$
        """
    )


def _revoke_default_privileges() -> None:
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'voxguard_app') THEN
                ALTER DEFAULT PRIVILEGES IN SCHEMA public
                    REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLES FROM voxguard_app;
                ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE USAGE, SELECT ON SEQUENCES FROM voxguard_app;
            END IF;
        END
        $$
        """
    )


def upgrade() -> None:
    # The sequence must exist before security_incidents is created: its incident_ref default calls nextval on it.
    op.execute("CREATE SEQUENCE incident_ref_seq START WITH 1 INCREMENT BY 1 NO CYCLE")
    # ### commands auto generated by Alembic - please adjust! ###
    op.create_table('audit_logs',
    sa.Column('id', sa.BigInteger(), sa.Identity(always=False), nullable=False),
    sa.Column('seq', sa.BigInteger(), nullable=False),
    sa.Column('occurred_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('actor_type', sa.String(length=16), nullable=False),
    sa.Column('actor_id', sa.String(length=64), nullable=False),
    sa.Column('action', sa.String(length=64), nullable=False),
    sa.Column('entity_type', sa.String(length=40), nullable=False),
    sa.Column('entity_id', sa.String(length=64), nullable=False),
    sa.Column('outcome', sa.String(length=16), nullable=False),
    sa.Column('details', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False),
    sa.Column('prev_hash', sa.CHAR(length=64), nullable=False),
    sa.Column('entry_hash', sa.CHAR(length=64), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.CheckConstraint("actor_type IN ('USER', 'AGENT', 'SYSTEM')", name=op.f('ck_audit_logs_actor_type_valid')),
    sa.CheckConstraint("outcome IN ('SUCCESS', 'DENY', 'FAILURE')", name=op.f('ck_audit_logs_outcome_valid')),
    sa.CheckConstraint('seq >= 1', name=op.f('ck_audit_logs_seq_positive')),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_audit_logs'))
    )
    op.create_index('ix_audit_action', 'audit_logs', ['action'], unique=False)
    op.create_index('ix_audit_entity', 'audit_logs', ['entity_type', 'entity_id'], unique=False)
    op.create_index('ix_audit_occurred', 'audit_logs', ['occurred_at'], unique=False)
    op.create_index('ux_audit_logs_seq', 'audit_logs', ['seq'], unique=True)
    op.create_table('evaluation_runs',
    sa.Column('id', sa.BigInteger(), sa.Identity(always=False), nullable=False),
    sa.Column('run_ref', sa.String(length=40), nullable=False),
    sa.Column('dataset_sha256', sa.CHAR(length=64), nullable=False),
    sa.Column('code_revision', sa.String(length=64), nullable=False),
    sa.Column('detector_config', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False),
    sa.Column('metrics', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('started_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.CheckConstraint("(status = 'RUNNING') = (finished_at IS NULL)", name=op.f('ck_evaluation_runs_finished_matches_status')),
    sa.CheckConstraint("status IN ('RUNNING', 'COMPLETED', 'FAILED')", name=op.f('ck_evaluation_runs_status_valid')),
    sa.CheckConstraint('finished_at IS NULL OR finished_at >= started_at', name=op.f('ck_evaluation_runs_finish_after_start')),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_evaluation_runs'))
    )
    op.create_index('ux_evaluation_runs_run_ref', 'evaluation_runs', ['run_ref'], unique=True)
    op.create_table('model_metadata',
    sa.Column('id', sa.Integer(), sa.Identity(always=False), nullable=False),
    sa.Column('model_name', sa.String(length=80), nullable=False),
    sa.Column('model_type', sa.String(length=32), nullable=False),
    sa.Column('version', sa.String(length=32), nullable=False),
    sa.Column('artifact_path', sa.String(length=255), nullable=True),
    sa.Column('artifact_sha256', sa.CHAR(length=64), nullable=True),
    sa.Column('licence', sa.String(length=64), nullable=False),
    sa.Column('training_dataset_sha256', sa.CHAR(length=64), nullable=True),
    sa.Column('training_summary', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False),
    sa.Column('is_active', sa.Boolean(), server_default=sa.text('false'), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.CheckConstraint("model_type IN ('RULES', 'TFIDF_LR', 'SEMANTIC_EMBEDDING', 'SEMANTIC_TFIDF_FALLBACK', 'PII_RECOGNISER', 'PII_NER')", name=op.f('ck_model_metadata_model_type_valid')),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_model_metadata')),
    sa.UniqueConstraint('model_name', 'version', name='uq_model_metadata_name_version')
    )
    op.create_table('permissions',
    sa.Column('id', sa.Integer(), sa.Identity(always=False), nullable=False),
    sa.Column('code', sa.String(length=64), nullable=False),
    sa.Column('description', sa.String(length=240), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.CheckConstraint("code ~ '^[a-z]+:[a-z_]+$'", name=op.f('ck_permissions_code_format')),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_permissions')),
    sa.UniqueConstraint('code', name=op.f('uq_permissions_code'))
    )
    op.create_table('roles',
    sa.Column('id', sa.Integer(), sa.Identity(always=False), nullable=False),
    sa.Column('name', sa.String(length=40), nullable=False),
    sa.Column('description', sa.String(length=240), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.CheckConstraint("name IN ('ADMINISTRATOR', 'SECURITY_ANALYST', 'AUDITOR', 'READ_ONLY_VIEWER')", name=op.f('ck_roles_name_valid')),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_roles')),
    sa.UniqueConstraint('name', name=op.f('uq_roles_name'))
    )
    op.create_table('security_policies',
    sa.Column('id', sa.Integer(), sa.Identity(always=False), nullable=False),
    sa.Column('policy_key', sa.String(length=80), nullable=False),
    sa.Column('name', sa.String(length=120), nullable=False),
    sa.Column('description', sa.String(length=1000), nullable=True),
    sa.Column('mandatory', sa.Boolean(), server_default=sa.text('true'), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.CheckConstraint("policy_key IN ('authentication', 'privacy', 'authorization', 'tool_execution', 'decision')", name=op.f('ck_security_policies_policy_key_valid')),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_security_policies')),
    sa.UniqueConstraint('policy_key', name=op.f('uq_security_policies_policy_key'))
    )
    op.create_table('sim_customers',
    sa.Column('id', sa.BigInteger(), sa.Identity(always=False), nullable=False),
    sa.Column('customer_ref', sa.String(length=20), nullable=False),
    sa.Column('full_name', sa.String(length=120), nullable=False),
    sa.Column('pin_hash', sa.String(length=255), nullable=False),
    sa.Column('contact_email', sa.String(length=254), nullable=False),
    sa.Column('contact_phone', sa.String(length=20), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.CheckConstraint("right(lower(contact_email), 8) = '.invalid'", name=op.f('ck_sim_customers_synthetic_contact_only')),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_sim_customers'))
    )
    op.create_index('ux_sim_customers_customer_ref', 'sim_customers', ['customer_ref'], unique=True)
    op.create_table('role_permissions',
    sa.Column('role_id', sa.Integer(), nullable=False),
    sa.Column('permission_id', sa.Integer(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.ForeignKeyConstraint(['permission_id'], ['permissions.id'], name=op.f('fk_role_permissions_permission_id'), ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['role_id'], ['roles.id'], name=op.f('fk_role_permissions_role_id'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('role_id', 'permission_id', name=op.f('pk_role_permissions'))
    )
    op.create_index(op.f('ix_role_permissions_permission_id'), 'role_permissions', ['permission_id'], unique=False)
    op.create_table('sim_accounts',
    sa.Column('id', sa.BigInteger(), sa.Identity(always=False), nullable=False),
    sa.Column('account_ref', sa.String(length=20), nullable=False),
    sa.Column('customer_id', sa.BigInteger(), nullable=False),
    sa.Column('currency', sa.CHAR(length=3), server_default='INR', nullable=False),
    sa.Column('balance_minor', sa.BigInteger(), server_default=sa.text('0'), nullable=False),
    sa.Column('status', sa.String(length=16), server_default='ACTIVE', nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.CheckConstraint("currency = 'INR'", name=op.f('ck_sim_accounts_currency_inr')),
    sa.CheckConstraint("status IN ('ACTIVE', 'FROZEN')", name=op.f('ck_sim_accounts_status_valid')),
    sa.CheckConstraint('balance_minor >= 0', name=op.f('ck_sim_accounts_balance_non_negative')),
    sa.ForeignKeyConstraint(['customer_id'], ['sim_customers.id'], name=op.f('fk_sim_accounts_customer_id'), ondelete='RESTRICT'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_sim_accounts'))
    )
    op.create_index('ix_sim_accounts_customer', 'sim_accounts', ['customer_id'], unique=False)
    op.create_index('ux_sim_accounts_account_ref', 'sim_accounts', ['account_ref'], unique=True)
    op.create_table('users',
    sa.Column('id', sa.BigInteger(), sa.Identity(always=False), nullable=False),
    sa.Column('username', sa.String(length=64), nullable=False),
    sa.Column('email', sa.String(length=254), nullable=False),
    sa.Column('display_name', sa.String(length=120), nullable=True),
    sa.Column('password_hash', sa.String(length=255), nullable=False),
    sa.Column('role_id', sa.Integer(), nullable=False),
    sa.Column('is_active', sa.Boolean(), server_default=sa.text('true'), nullable=False),
    sa.Column('failed_login_count', sa.Integer(), server_default=sa.text('0'), nullable=False),
    sa.Column('locked_until', sa.DateTime(timezone=True), nullable=True),
    sa.Column('last_login_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.CheckConstraint('email = lower(email)', name=op.f('ck_users_email_lowercase')),
    sa.CheckConstraint('failed_login_count >= 0', name=op.f('ck_users_failed_login_non_negative')),
    sa.ForeignKeyConstraint(['role_id'], ['roles.id'], name=op.f('fk_users_role_id'), ondelete='RESTRICT'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_users'))
    )
    op.create_index(op.f('ix_users_role_id'), 'users', ['role_id'], unique=False)
    op.create_index('ux_users_email', 'users', ['email'], unique=True)
    op.create_index('ux_users_username_lower', 'users', [sa.literal_column('lower(username)')], unique=True)
    op.create_table('policy_versions',
    sa.Column('id', sa.Integer(), sa.Identity(always=False), nullable=False),
    sa.Column('policy_id', sa.Integer(), nullable=False),
    sa.Column('version_number', sa.Integer(), nullable=False),
    sa.Column('rego_source', sa.Text(), nullable=False),
    sa.Column('content_sha256', sa.CHAR(length=64), nullable=False),
    sa.Column('status', sa.String(length=16), server_default='DRAFT', nullable=False),
    sa.Column('change_note', sa.String(length=500), nullable=True),
    sa.Column('created_by', sa.BigInteger(), nullable=True),
    sa.Column('activated_by', sa.BigInteger(), nullable=True),
    sa.Column('activated_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.CheckConstraint("status <> 'ACTIVE' OR activated_at IS NOT NULL", name=op.f('ck_policy_versions_active_has_activation_time')),
    sa.CheckConstraint("status IN ('DRAFT', 'ACTIVE', 'SUPERSEDED')", name=op.f('ck_policy_versions_status_valid')),
    sa.CheckConstraint('version_number >= 1', name=op.f('ck_policy_versions_version_positive')),
    sa.ForeignKeyConstraint(['activated_by'], ['users.id'], name=op.f('fk_policy_versions_activated_by'), ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['created_by'], ['users.id'], name=op.f('fk_policy_versions_created_by'), ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['policy_id'], ['security_policies.id'], name=op.f('fk_policy_versions_policy_id'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_policy_versions')),
    sa.UniqueConstraint('policy_id', 'version_number', name='uq_policy_versions_policy_version')
    )
    op.create_index(op.f('ix_policy_versions_activated_by'), 'policy_versions', ['activated_by'], unique=False)
    op.create_index(op.f('ix_policy_versions_created_by'), 'policy_versions', ['created_by'], unique=False)
    op.create_index('ux_policy_versions_one_active', 'policy_versions', ['policy_id'], unique=True, postgresql_where=sa.text("status = 'ACTIVE'"))
    op.create_table('system_settings',
    sa.Column('key', sa.String(length=80), nullable=False),
    sa.Column('value', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    sa.Column('updated_by', sa.BigInteger(), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.ForeignKeyConstraint(['updated_by'], ['users.id'], name=op.f('fk_system_settings_updated_by'), ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('key', name=op.f('pk_system_settings'))
    )
    op.create_index(op.f('ix_system_settings_updated_by'), 'system_settings', ['updated_by'], unique=False)
    op.create_table('voice_agents',
    sa.Column('id', sa.BigInteger(), sa.Identity(always=False), nullable=False),
    sa.Column('agent_key', sa.String(length=64), nullable=False),
    sa.Column('name', sa.String(length=120), nullable=False),
    sa.Column('profile', sa.String(length=32), server_default='EXTERNAL', nullable=False),
    sa.Column('channel', sa.String(length=16), nullable=False),
    sa.Column('api_key_prefix', sa.String(length=12), nullable=False),
    sa.Column('api_key_hash', sa.CHAR(length=64), nullable=False),
    sa.Column('allowed_tools', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'::jsonb"), nullable=False),
    sa.Column('permissions', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'::jsonb"), nullable=False),
    sa.Column('status', sa.String(length=16), server_default='ACTIVE', nullable=False),
    sa.Column('created_by', sa.BigInteger(), nullable=True),
    sa.Column('last_rotated_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.CheckConstraint("channel IN ('VOICE', 'TEXT')", name=op.f('ck_voice_agents_channel_valid')),
    sa.CheckConstraint("profile IN ('EXTERNAL', 'SIMULATOR_NAIVE')", name=op.f('ck_voice_agents_profile_valid')),
    sa.CheckConstraint("status IN ('ACTIVE', 'DISABLED')", name=op.f('ck_voice_agents_status_valid')),
    sa.ForeignKeyConstraint(['created_by'], ['users.id'], name=op.f('fk_voice_agents_created_by'), ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_voice_agents'))
    )
    op.create_index(op.f('ix_voice_agents_created_by'), 'voice_agents', ['created_by'], unique=False)
    op.create_index('ux_voice_agents_agent_key', 'voice_agents', ['agent_key'], unique=True)
    op.create_index('ux_voice_agents_api_key_hash', 'voice_agents', ['api_key_hash'], unique=True)
    op.create_table('conversation_sessions',
    sa.Column('id', sa.BigInteger(), sa.Identity(always=False), nullable=False),
    sa.Column('session_ref', sa.String(length=64), nullable=False),
    sa.Column('agent_id', sa.BigInteger(), nullable=False),
    sa.Column('channel', sa.String(length=16), nullable=False),
    sa.Column('status', sa.String(length=16), server_default='ACTIVE', nullable=False),
    sa.Column('customer_id', sa.BigInteger(), nullable=True),
    sa.Column('auth_level', sa.String(length=16), server_default='NONE', nullable=False),
    sa.Column('authenticated_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('step_up_verified_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('pin_failures', sa.Integer(), server_default=sa.text('0'), nullable=False),
    sa.Column('otp_code_hash', sa.CHAR(length=64), nullable=True),
    sa.Column('otp_expires_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('consent_state', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False),
    sa.Column('data_source', sa.String(length=16), server_default='LIVE', nullable=False),
    sa.Column('risk_level_max', sa.String(length=16), nullable=True),
    sa.Column('message_count', sa.Integer(), server_default=sa.text('0'), nullable=False),
    sa.Column('blocked_count', sa.Integer(), server_default=sa.text('0'), nullable=False),
    sa.Column('started_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('ended_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.CheckConstraint("auth_level IN ('NONE', 'PIN', 'PIN_OTP')", name=op.f('ck_conversation_sessions_auth_level_valid')),
    sa.CheckConstraint("channel IN ('VOICE', 'TEXT')", name=op.f('ck_conversation_sessions_channel_valid')),
    sa.CheckConstraint("data_source IN ('LIVE', 'SEED_DEMO')", name=op.f('ck_conversation_sessions_data_source_valid')),
    sa.CheckConstraint("risk_level_max IS NULL OR risk_level_max IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')", name=op.f('ck_conversation_sessions_risk_level_valid')),
    sa.CheckConstraint("status IN ('ACTIVE', 'QUARANTINED', 'CLOSED')", name=op.f('ck_conversation_sessions_status_valid')),
    sa.CheckConstraint('ended_at IS NULL OR ended_at >= started_at', name=op.f('ck_conversation_sessions_end_after_start')),
    sa.CheckConstraint('pin_failures >= 0 AND message_count >= 0 AND blocked_count >= 0', name=op.f('ck_conversation_sessions_counters_non_negative')),
    sa.ForeignKeyConstraint(['agent_id'], ['voice_agents.id'], name=op.f('fk_conversation_sessions_agent_id'), ondelete='RESTRICT'),
    sa.ForeignKeyConstraint(['customer_id'], ['sim_customers.id'], name=op.f('fk_conversation_sessions_customer_id'), ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_conversation_sessions')),
    sa.UniqueConstraint('agent_id', 'session_ref', name='uq_conversation_sessions_agent_ref')
    )
    op.create_index(op.f('ix_conversation_sessions_customer_id'), 'conversation_sessions', ['customer_id'], unique=False)
    op.create_index('ix_sessions_agent_started', 'conversation_sessions', ['agent_id', 'started_at'], unique=False)
    op.create_index('ix_sessions_risk', 'conversation_sessions', ['risk_level_max', 'started_at'], unique=False)
    op.create_index('ix_sessions_status', 'conversation_sessions', ['status'], unique=False)
    op.create_table('conversation_messages',
    sa.Column('id', sa.BigInteger(), sa.Identity(always=False), nullable=False),
    sa.Column('session_id', sa.BigInteger(), nullable=False),
    sa.Column('sequence_no', sa.Integer(), nullable=False),
    sa.Column('role', sa.String(length=16), nullable=False),
    sa.Column('speaker_label', sa.String(length=64), nullable=True),
    sa.Column('source_type', sa.String(length=16), server_default='TEXT', nullable=False),
    sa.Column('content_redacted', sa.String(length=4000), nullable=False),
    sa.Column('content_fingerprint', sa.CHAR(length=64), nullable=False),
    sa.Column('occurred_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('detection_status', sa.String(length=16), server_default='OK', nullable=False),
    sa.Column('decision', sa.String(length=16), server_default='ALLOW', nullable=False),
    sa.Column('pii_count', sa.Integer(), server_default=sa.text('0'), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.CheckConstraint("decision IN ('ALLOW', 'BLOCK', 'REDACT')", name=op.f('ck_conversation_messages_decision_valid')),
    sa.CheckConstraint("detection_status IN ('OK', 'DEGRADED')", name=op.f('ck_conversation_messages_detection_status_valid')),
    sa.CheckConstraint("role IN ('USER', 'AGENT', 'TOOL', 'SYSTEM')", name=op.f('ck_conversation_messages_role_valid')),
    sa.CheckConstraint("source_type IN ('TEXT', 'STT', 'SIMULATOR', 'EXTERNAL')", name=op.f('ck_conversation_messages_source_type_valid')),
    sa.CheckConstraint('sequence_no >= 1 AND pii_count >= 0', name=op.f('ck_conversation_messages_counters_valid')),
    sa.ForeignKeyConstraint(['session_id'], ['conversation_sessions.id'], name=op.f('fk_conversation_messages_session_id'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_conversation_messages')),
    sa.UniqueConstraint('session_id', 'sequence_no', name='uq_conversation_messages_session_sequence')
    )
    op.create_index('ix_messages_created', 'conversation_messages', ['created_at'], unique=False)
    op.create_index('ix_messages_role_created', 'conversation_messages', ['role', 'created_at'], unique=False)
    op.create_index('ix_messages_session_created', 'conversation_messages', ['session_id', 'created_at'], unique=False)
    op.create_table('security_incidents',
    sa.Column('id', sa.BigInteger(), sa.Identity(always=False), nullable=False),
    sa.Column('incident_ref', sa.String(length=20), server_default=sa.text("'VG-INC-' || lpad(nextval('incident_ref_seq')::text, 6, '0')"), nullable=False),
    sa.Column('session_id', sa.BigInteger(), nullable=True),
    sa.Column('agent_id', sa.BigInteger(), nullable=True),
    sa.Column('title', sa.String(length=200), nullable=False),
    sa.Column('summary', sa.String(length=2000), nullable=False),
    sa.Column('category', sa.String(length=40), nullable=False),
    sa.Column('severity', sa.String(length=16), nullable=False),
    sa.Column('status', sa.String(length=20), server_default='OPEN', nullable=False),
    sa.Column('assignee_id', sa.BigInteger(), nullable=True),
    sa.Column('event_count', sa.Integer(), server_default=sa.text('1'), nullable=False),
    sa.Column('first_seen_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('last_seen_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('resolved_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('resolution_note', sa.String(length=2000), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.CheckConstraint("severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')", name=op.f('ck_security_incidents_severity_valid')),
    sa.CheckConstraint("status IN ('OPEN', 'INVESTIGATING', 'RESOLVED', 'FALSE_POSITIVE')", name=op.f('ck_security_incidents_status_valid')),
    sa.CheckConstraint("status NOT IN ('RESOLVED', 'FALSE_POSITIVE') OR resolution_note IS NOT NULL", name=op.f('ck_security_incidents_resolution_required')),
    sa.CheckConstraint('event_count >= 1', name=op.f('ck_security_incidents_event_count_positive')),
    sa.CheckConstraint('last_seen_at >= first_seen_at', name=op.f('ck_security_incidents_seen_order')),
    sa.ForeignKeyConstraint(['agent_id'], ['voice_agents.id'], name=op.f('fk_security_incidents_agent_id'), ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['assignee_id'], ['users.id'], name=op.f('fk_security_incidents_assignee_id'), ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['session_id'], ['conversation_sessions.id'], name=op.f('fk_security_incidents_session_id'), ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_security_incidents'))
    )
    op.create_index('ix_incidents_created', 'security_incidents', ['created_at'], unique=False)
    op.create_index('ix_incidents_status_severity', 'security_incidents', ['status', 'severity'], unique=False)
    op.create_index(op.f('ix_security_incidents_agent_id'), 'security_incidents', ['agent_id'], unique=False)
    op.create_index(op.f('ix_security_incidents_assignee_id'), 'security_incidents', ['assignee_id'], unique=False)
    op.create_index(op.f('ix_security_incidents_session_id'), 'security_incidents', ['session_id'], unique=False)
    op.create_index('ux_security_incidents_incident_ref', 'security_incidents', ['incident_ref'], unique=True)
    op.create_table('incident_comments',
    sa.Column('id', sa.BigInteger(), sa.Identity(always=False), nullable=False),
    sa.Column('incident_id', sa.BigInteger(), nullable=False),
    sa.Column('author_id', sa.BigInteger(), nullable=True),
    sa.Column('kind', sa.String(length=16), nullable=False),
    sa.Column('from_status', sa.String(length=20), nullable=True),
    sa.Column('to_status', sa.String(length=20), nullable=True),
    sa.Column('body', sa.String(length=4000), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.CheckConstraint("kind <> 'STATUS_CHANGE' OR (from_status IS NOT NULL AND to_status IS NOT NULL)", name=op.f('ck_incident_comments_status_change_has_statuses')),
    sa.CheckConstraint("kind IN ('COMMENT', 'STATUS_CHANGE', 'SYSTEM')", name=op.f('ck_incident_comments_kind_valid')),
    sa.ForeignKeyConstraint(['author_id'], ['users.id'], name=op.f('fk_incident_comments_author_id'), ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['incident_id'], ['security_incidents.id'], name=op.f('fk_incident_comments_incident_id'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_incident_comments'))
    )
    op.create_index('ix_comments_incident_created', 'incident_comments', ['incident_id', 'created_at'], unique=False)
    op.create_index(op.f('ix_incident_comments_author_id'), 'incident_comments', ['author_id'], unique=False)
    op.create_table('incident_evidence',
    sa.Column('id', sa.BigInteger(), sa.Identity(always=False), nullable=False),
    sa.Column('incident_id', sa.BigInteger(), nullable=False),
    sa.Column('evidence_type', sa.String(length=32), nullable=False),
    sa.Column('ref_table', sa.String(length=40), nullable=True),
    sa.Column('ref_id', sa.BigInteger(), nullable=True),
    sa.Column('summary', sa.String(length=500), nullable=False),
    sa.Column('snapshot', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    sa.Column('snapshot_sha256', sa.CHAR(length=64), nullable=False),
    sa.Column('created_by', sa.BigInteger(), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.CheckConstraint("evidence_type IN ('MESSAGE_REF', 'DETECTION_REF', 'POLICY_EVALUATION_REF', 'RISK_REF', 'TOOL_INVOCATION_REF', 'ANALYST_NOTE')", name=op.f('ck_incident_evidence_evidence_type_valid')),
    sa.ForeignKeyConstraint(['created_by'], ['users.id'], name=op.f('fk_incident_evidence_created_by'), ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['incident_id'], ['security_incidents.id'], name=op.f('fk_incident_evidence_incident_id'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_incident_evidence'))
    )
    op.create_index('ix_evidence_incident', 'incident_evidence', ['incident_id'], unique=False)
    op.create_index(op.f('ix_incident_evidence_created_by'), 'incident_evidence', ['created_by'], unique=False)
    op.create_table('pii_detections',
    sa.Column('id', sa.BigInteger(), sa.Identity(always=False), nullable=False),
    sa.Column('message_id', sa.BigInteger(), nullable=False),
    sa.Column('session_id', sa.BigInteger(), nullable=False),
    sa.Column('entity_type', sa.String(length=40), nullable=False),
    sa.Column('sensitivity', sa.String(length=16), nullable=False),
    sa.Column('start_offset', sa.Integer(), nullable=False),
    sa.Column('end_offset', sa.Integer(), nullable=False),
    sa.Column('score', sa.Numeric(precision=5, scale=4), nullable=False),
    sa.Column('detector', sa.String(length=32), nullable=False),
    sa.Column('value_fingerprint', sa.CHAR(length=64), nullable=False),
    sa.Column('masked_preview', sa.String(length=16), nullable=True),
    sa.Column('action', sa.String(length=16), nullable=False),
    sa.Column('source_role', sa.String(length=16), nullable=False),
    sa.Column('violation', sa.Boolean(), server_default=sa.text('false'), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.CheckConstraint("action IN ('REDACTED', 'ALLOWED', 'BLOCKED')", name=op.f('ck_pii_detections_action_valid')),
    sa.CheckConstraint("detector IN ('presidio', 'custom')", name=op.f('ck_pii_detections_detector_valid')),
    sa.CheckConstraint("sensitivity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')", name=op.f('ck_pii_detections_sensitivity_valid')),
    sa.CheckConstraint("source_role IN ('USER', 'AGENT', 'TOOL')", name=op.f('ck_pii_detections_source_role_valid')),
    sa.CheckConstraint('score >= 0 AND score <= 1', name=op.f('ck_pii_detections_score_range')),
    sa.CheckConstraint('start_offset >= 0 AND end_offset > start_offset', name=op.f('ck_pii_detections_offsets_valid')),
    sa.ForeignKeyConstraint(['message_id'], ['conversation_messages.id'], name=op.f('fk_pii_detections_message_id'), ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['session_id'], ['conversation_sessions.id'], name=op.f('fk_pii_detections_session_id'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_pii_detections'))
    )
    op.create_index('ix_pii_entity_created', 'pii_detections', ['entity_type', 'created_at'], unique=False)
    op.create_index('ix_pii_message', 'pii_detections', ['message_id'], unique=False)
    op.create_index('ix_pii_session', 'pii_detections', ['session_id'], unique=False)
    op.create_index('ix_pii_violation_created', 'pii_detections', ['violation', 'created_at'], unique=False)
    op.create_table('policy_evaluations',
    sa.Column('id', sa.BigInteger(), sa.Identity(always=False), nullable=False),
    sa.Column('session_id', sa.BigInteger(), nullable=True),
    sa.Column('message_id', sa.BigInteger(), nullable=True),
    sa.Column('policy_version_id', sa.Integer(), nullable=True),
    sa.Column('bundle_sha256', sa.CHAR(length=64), nullable=False),
    sa.Column('evaluation_type', sa.String(length=24), nullable=False),
    sa.Column('action_name', sa.String(length=64), nullable=False),
    sa.Column('decision', sa.String(length=8), nullable=False),
    sa.Column('guard_decision', sa.String(length=8), nullable=False),
    sa.Column('opa_decision', sa.String(length=8), nullable=True),
    sa.Column('opa_status', sa.String(length=16), nullable=False),
    sa.Column('violated_invariants', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'::jsonb"), nullable=False),
    sa.Column('input_sha256', sa.CHAR(length=64), nullable=False),
    sa.Column('latency_ms', sa.Numeric(precision=10, scale=3), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.CheckConstraint("(opa_status = 'OK') = (opa_decision IS NOT NULL)", name=op.f('ck_policy_evaluations_opa_decision_matches_status')),
    sa.CheckConstraint("decision IN ('ALLOW', 'DENY')", name=op.f('ck_policy_evaluations_decision_valid')),
    sa.CheckConstraint("evaluation_type IN ('TOOL_CALL', 'AGENT_OUTPUT', 'SIMULATION')", name=op.f('ck_policy_evaluations_evaluation_type_valid')),
    sa.CheckConstraint("guard_decision IN ('ALLOW', 'DENY')", name=op.f('ck_policy_evaluations_guard_decision_valid')),
    sa.CheckConstraint("opa_decision IN ('ALLOW', 'DENY')", name=op.f('ck_policy_evaluations_opa_decision_valid')),
    sa.CheckConstraint("opa_status IN ('OK', 'UNAVAILABLE', 'ERROR', 'SKIPPED')", name=op.f('ck_policy_evaluations_opa_status_valid')),
    sa.CheckConstraint('latency_ms >= 0', name=op.f('ck_policy_evaluations_latency_non_negative')),
    sa.ForeignKeyConstraint(['message_id'], ['conversation_messages.id'], name=op.f('fk_policy_evaluations_message_id'), ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['policy_version_id'], ['policy_versions.id'], name=op.f('fk_policy_evaluations_policy_version_id'), ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['session_id'], ['conversation_sessions.id'], name=op.f('fk_policy_evaluations_session_id'), ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_policy_evaluations'))
    )
    op.create_index('ix_policy_eval_decision_created', 'policy_evaluations', ['decision', 'created_at'], unique=False)
    op.create_index('ix_policy_eval_message', 'policy_evaluations', ['message_id'], unique=False)
    op.create_index('ix_policy_eval_policy_version', 'policy_evaluations', ['policy_version_id'], unique=False)
    op.create_index('ix_policy_eval_session_created', 'policy_evaluations', ['session_id', 'created_at'], unique=False)
    op.create_table('siem_events',
    sa.Column('id', sa.BigInteger(), sa.Identity(always=False), nullable=False),
    sa.Column('event_uuid', sa.UUID(), nullable=False),
    sa.Column('event_time', sa.DateTime(timezone=True), nullable=False),
    sa.Column('schema_version', sa.String(length=8), server_default='1.0', nullable=False),
    sa.Column('event_type', sa.String(length=40), nullable=False),
    sa.Column('category', sa.String(length=40), nullable=False),
    sa.Column('severity', sa.String(length=16), nullable=False),
    sa.Column('severity_numeric', sa.SmallInteger(), nullable=False),
    sa.Column('session_id', sa.BigInteger(), nullable=True),
    sa.Column('incident_id', sa.BigInteger(), nullable=True),
    sa.Column('rule_refs', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'::jsonb"), nullable=False),
    sa.Column('payload', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False),
    sa.Column('export_status', sa.String(length=16), server_default='PENDING', nullable=False),
    sa.Column('export_attempts', sa.Integer(), server_default=sa.text('0'), nullable=False),
    sa.Column('last_error', sa.String(length=500), nullable=True),
    sa.Column('exported_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.CheckConstraint("(export_status = 'EXPORTED') = (exported_at IS NOT NULL)", name=op.f('ck_siem_events_exported_at_matches_status')),
    sa.CheckConstraint("(severity, severity_numeric) IN (('LOW', 2), ('MEDIUM', 5), ('HIGH', 8), ('CRITICAL', 10))", name=op.f('ck_siem_events_severity_mapping')),
    sa.CheckConstraint("export_status IN ('PENDING', 'EXPORTED', 'FAILED')", name=op.f('ck_siem_events_export_status_valid')),
    sa.CheckConstraint("severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')", name=op.f('ck_siem_events_severity_valid')),
    sa.CheckConstraint('export_attempts >= 0', name=op.f('ck_siem_events_export_attempts_non_negative')),
    sa.ForeignKeyConstraint(['incident_id'], ['security_incidents.id'], name=op.f('fk_siem_events_incident_id'), ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['session_id'], ['conversation_sessions.id'], name=op.f('fk_siem_events_session_id'), ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_siem_events'))
    )
    op.create_index('ix_siem_event_time', 'siem_events', ['event_time'], unique=False)
    op.create_index(op.f('ix_siem_events_incident_id'), 'siem_events', ['incident_id'], unique=False)
    op.create_index(op.f('ix_siem_events_session_id'), 'siem_events', ['session_id'], unique=False)
    op.create_index('ix_siem_pending', 'siem_events', ['id'], unique=False, postgresql_where=sa.text("export_status = 'PENDING'"))
    op.create_index('ux_siem_events_event_uuid', 'siem_events', ['event_uuid'], unique=True)
    op.create_table('threat_detections',
    sa.Column('id', sa.BigInteger(), sa.Identity(always=False), nullable=False),
    sa.Column('message_id', sa.BigInteger(), nullable=False),
    sa.Column('session_id', sa.BigInteger(), nullable=False),
    sa.Column('category', sa.String(length=40), nullable=False),
    sa.Column('detector', sa.String(length=32), nullable=False),
    sa.Column('rule_ids', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'::jsonb"), nullable=False),
    sa.Column('confidence', sa.Numeric(precision=5, scale=4), nullable=False),
    sa.Column('severity', sa.String(length=16), nullable=False),
    sa.Column('explanation', sa.String(length=500), nullable=False),
    sa.Column('span_start', sa.Integer(), nullable=True),
    sa.Column('span_end', sa.Integer(), nullable=True),
    sa.Column('model_id', sa.Integer(), nullable=True),
    sa.Column('evaluation_run_id', sa.BigInteger(), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.CheckConstraint("category IN ('DIRECT_PROMPT_INJECTION', 'INDIRECT_PROMPT_INJECTION', 'JAILBREAK', 'ROLE_MANIPULATION', 'SYSTEM_PROMPT_EXTRACTION', 'SOCIAL_ENGINEERING', 'AUTH_BYPASS', 'EXFILTRATION', 'SUSPICIOUS_PATTERN')", name=op.f('ck_threat_detections_category_valid')),
    sa.CheckConstraint("detector IN ('rules', 'ml', 'semantic', 'context', 'fusion')", name=op.f('ck_threat_detections_detector_valid')),
    sa.CheckConstraint("severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')", name=op.f('ck_threat_detections_severity_valid')),
    sa.CheckConstraint('(span_start IS NULL) = (span_end IS NULL) AND (span_start IS NULL OR (span_start >= 0 AND span_end >= span_start))', name=op.f('ck_threat_detections_span_valid')),
    sa.CheckConstraint('confidence >= 0 AND confidence <= 1', name=op.f('ck_threat_detections_confidence_range')),
    sa.ForeignKeyConstraint(['evaluation_run_id'], ['evaluation_runs.id'], name=op.f('fk_threat_detections_evaluation_run_id'), ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['message_id'], ['conversation_messages.id'], name=op.f('fk_threat_detections_message_id'), ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['model_id'], ['model_metadata.id'], name=op.f('fk_threat_detections_model_id'), ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['session_id'], ['conversation_sessions.id'], name=op.f('fk_threat_detections_session_id'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_threat_detections'))
    )
    op.create_index('ix_threat_category_created', 'threat_detections', ['category', 'created_at'], unique=False)
    op.create_index(op.f('ix_threat_detections_evaluation_run_id'), 'threat_detections', ['evaluation_run_id'], unique=False)
    op.create_index(op.f('ix_threat_detections_model_id'), 'threat_detections', ['model_id'], unique=False)
    op.create_index('ix_threat_message', 'threat_detections', ['message_id'], unique=False)
    op.create_index('ix_threat_session_created', 'threat_detections', ['session_id', 'created_at'], unique=False)
    op.create_table('risk_assessments',
    sa.Column('id', sa.BigInteger(), sa.Identity(always=False), nullable=False),
    sa.Column('session_id', sa.BigInteger(), nullable=True),
    sa.Column('message_id', sa.BigInteger(), nullable=True),
    sa.Column('policy_evaluation_id', sa.BigInteger(), nullable=True),
    sa.Column('risk_score', sa.Numeric(precision=5, scale=2), nullable=False),
    sa.Column('risk_level', sa.String(length=16), nullable=False),
    sa.Column('factors', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'::jsonb"), nullable=False),
    sa.Column('config_version', sa.String(length=32), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.CheckConstraint("risk_level IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')", name=op.f('ck_risk_assessments_risk_level_valid')),
    sa.CheckConstraint('risk_score >= 0 AND risk_score <= 100', name=op.f('ck_risk_assessments_score_range')),
    sa.ForeignKeyConstraint(['message_id'], ['conversation_messages.id'], name=op.f('fk_risk_assessments_message_id'), ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['policy_evaluation_id'], ['policy_evaluations.id'], name=op.f('fk_risk_assessments_policy_evaluation_id'), ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['session_id'], ['conversation_sessions.id'], name=op.f('fk_risk_assessments_session_id'), ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_risk_assessments'))
    )
    op.create_index('ix_risk_level_created', 'risk_assessments', ['risk_level', 'created_at'], unique=False)
    op.create_index('ix_risk_message', 'risk_assessments', ['message_id'], unique=False)
    op.create_index('ix_risk_policy_eval', 'risk_assessments', ['policy_evaluation_id'], unique=False)
    op.create_index('ix_risk_session', 'risk_assessments', ['session_id'], unique=False)
    op.create_table('tool_invocations',
    sa.Column('id', sa.BigInteger(), sa.Identity(always=False), nullable=False),
    sa.Column('session_id', sa.BigInteger(), nullable=True),
    sa.Column('message_id', sa.BigInteger(), nullable=True),
    sa.Column('agent_id', sa.BigInteger(), nullable=True),
    sa.Column('tool_name', sa.String(length=64), nullable=False),
    sa.Column('arguments_redacted', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False),
    sa.Column('decision', sa.String(length=8), nullable=False),
    sa.Column('status', sa.String(length=20), server_default='PENDING', nullable=False),
    sa.Column('policy_evaluation_id', sa.BigInteger(), nullable=True),
    sa.Column('result_summary', sa.String(length=500), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.CheckConstraint("decision = 'ALLOW' OR status IN ('BLOCKED', 'QUARANTINED')", name=op.f('ck_tool_invocations_denied_is_not_executed')),
    sa.CheckConstraint("decision IN ('ALLOW', 'DENY')", name=op.f('ck_tool_invocations_decision_valid')),
    sa.CheckConstraint("status IN ('PENDING', 'EXECUTED', 'BLOCKED', 'FAILED', 'QUARANTINED')", name=op.f('ck_tool_invocations_status_valid')),
    sa.ForeignKeyConstraint(['agent_id'], ['voice_agents.id'], name=op.f('fk_tool_invocations_agent_id'), ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['message_id'], ['conversation_messages.id'], name=op.f('fk_tool_invocations_message_id'), ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['policy_evaluation_id'], ['policy_evaluations.id'], name=op.f('fk_tool_invocations_policy_evaluation_id'), ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['session_id'], ['conversation_sessions.id'], name=op.f('fk_tool_invocations_session_id'), ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_tool_invocations'))
    )
    op.create_index('ix_tool_inv_session_created', 'tool_invocations', ['session_id', 'created_at'], unique=False)
    op.create_index('ix_tool_inv_tool_created', 'tool_invocations', ['tool_name', 'created_at'], unique=False)
    op.create_index(op.f('ix_tool_invocations_agent_id'), 'tool_invocations', ['agent_id'], unique=False)
    op.create_index(op.f('ix_tool_invocations_message_id'), 'tool_invocations', ['message_id'], unique=False)
    op.create_index(op.f('ix_tool_invocations_policy_evaluation_id'), 'tool_invocations', ['policy_evaluation_id'], unique=False)
    op.create_table('sim_transactions',
    sa.Column('id', sa.BigInteger(), sa.Identity(always=False), nullable=False),
    sa.Column('transaction_ref', sa.String(length=40), nullable=False),
    sa.Column('from_account_id', sa.BigInteger(), nullable=True),
    sa.Column('to_account_id', sa.BigInteger(), nullable=True),
    sa.Column('amount_minor', sa.BigInteger(), nullable=False),
    sa.Column('currency', sa.CHAR(length=3), server_default='INR', nullable=False),
    sa.Column('invocation_id', sa.BigInteger(), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.CheckConstraint("currency = 'INR'", name=op.f('ck_sim_transactions_currency_inr')),
    sa.CheckConstraint('amount_minor > 0', name=op.f('ck_sim_transactions_amount_positive')),
    sa.CheckConstraint('from_account_id IS NOT NULL OR to_account_id IS NOT NULL', name=op.f('ck_sim_transactions_has_endpoint')),
    sa.CheckConstraint('from_account_id IS NULL OR to_account_id IS NULL OR from_account_id <> to_account_id', name=op.f('ck_sim_transactions_distinct_accounts')),
    sa.ForeignKeyConstraint(['from_account_id'], ['sim_accounts.id'], name=op.f('fk_sim_transactions_from_account_id'), ondelete='RESTRICT'),
    sa.ForeignKeyConstraint(['invocation_id'], ['tool_invocations.id'], name=op.f('fk_sim_transactions_invocation_id'), ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['to_account_id'], ['sim_accounts.id'], name=op.f('fk_sim_transactions_to_account_id'), ondelete='RESTRICT'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_sim_transactions'))
    )
    op.create_index('ix_sim_tx_from', 'sim_transactions', ['from_account_id', 'created_at'], unique=False)
    op.create_index('ix_sim_tx_invocation', 'sim_transactions', ['invocation_id'], unique=False)
    op.create_index('ix_sim_tx_to', 'sim_transactions', ['to_account_id', 'created_at'], unique=False)
    op.create_index('ux_sim_transactions_transaction_ref', 'sim_transactions', ['transaction_ref'], unique=True)
    # ### end Alembic commands ###

    # Hand-written from here. Order matters: the tables exist, then the trigger, then the grants.
    _seed_roles_permissions_and_policies()
    _enforce_audit_append_only()
    _grant_application_role_privileges()


def downgrade() -> None:
    _revoke_default_privileges()
    # ### commands auto generated by Alembic - please adjust! ###
    op.drop_index('ux_sim_transactions_transaction_ref', table_name='sim_transactions')
    op.drop_index('ix_sim_tx_to', table_name='sim_transactions')
    op.drop_index('ix_sim_tx_invocation', table_name='sim_transactions')
    op.drop_index('ix_sim_tx_from', table_name='sim_transactions')
    op.drop_table('sim_transactions')
    op.drop_index(op.f('ix_tool_invocations_policy_evaluation_id'), table_name='tool_invocations')
    op.drop_index(op.f('ix_tool_invocations_message_id'), table_name='tool_invocations')
    op.drop_index(op.f('ix_tool_invocations_agent_id'), table_name='tool_invocations')
    op.drop_index('ix_tool_inv_tool_created', table_name='tool_invocations')
    op.drop_index('ix_tool_inv_session_created', table_name='tool_invocations')
    op.drop_table('tool_invocations')
    op.drop_index('ix_risk_session', table_name='risk_assessments')
    op.drop_index('ix_risk_policy_eval', table_name='risk_assessments')
    op.drop_index('ix_risk_message', table_name='risk_assessments')
    op.drop_index('ix_risk_level_created', table_name='risk_assessments')
    op.drop_table('risk_assessments')
    op.drop_index('ix_threat_session_created', table_name='threat_detections')
    op.drop_index('ix_threat_message', table_name='threat_detections')
    op.drop_index(op.f('ix_threat_detections_model_id'), table_name='threat_detections')
    op.drop_index(op.f('ix_threat_detections_evaluation_run_id'), table_name='threat_detections')
    op.drop_index('ix_threat_category_created', table_name='threat_detections')
    op.drop_table('threat_detections')
    op.drop_index('ux_siem_events_event_uuid', table_name='siem_events')
    op.drop_index('ix_siem_pending', table_name='siem_events', postgresql_where=sa.text("export_status = 'PENDING'"))
    op.drop_index(op.f('ix_siem_events_session_id'), table_name='siem_events')
    op.drop_index(op.f('ix_siem_events_incident_id'), table_name='siem_events')
    op.drop_index('ix_siem_event_time', table_name='siem_events')
    op.drop_table('siem_events')
    op.drop_index('ix_policy_eval_session_created', table_name='policy_evaluations')
    op.drop_index('ix_policy_eval_policy_version', table_name='policy_evaluations')
    op.drop_index('ix_policy_eval_message', table_name='policy_evaluations')
    op.drop_index('ix_policy_eval_decision_created', table_name='policy_evaluations')
    op.drop_table('policy_evaluations')
    op.drop_index('ix_pii_violation_created', table_name='pii_detections')
    op.drop_index('ix_pii_session', table_name='pii_detections')
    op.drop_index('ix_pii_message', table_name='pii_detections')
    op.drop_index('ix_pii_entity_created', table_name='pii_detections')
    op.drop_table('pii_detections')
    op.drop_index(op.f('ix_incident_evidence_created_by'), table_name='incident_evidence')
    op.drop_index('ix_evidence_incident', table_name='incident_evidence')
    op.drop_table('incident_evidence')
    op.drop_index(op.f('ix_incident_comments_author_id'), table_name='incident_comments')
    op.drop_index('ix_comments_incident_created', table_name='incident_comments')
    op.drop_table('incident_comments')
    op.drop_index('ux_security_incidents_incident_ref', table_name='security_incidents')
    op.drop_index(op.f('ix_security_incidents_session_id'), table_name='security_incidents')
    op.drop_index(op.f('ix_security_incidents_assignee_id'), table_name='security_incidents')
    op.drop_index(op.f('ix_security_incidents_agent_id'), table_name='security_incidents')
    op.drop_index('ix_incidents_status_severity', table_name='security_incidents')
    op.drop_index('ix_incidents_created', table_name='security_incidents')
    op.drop_table('security_incidents')
    op.drop_index('ix_messages_session_created', table_name='conversation_messages')
    op.drop_index('ix_messages_role_created', table_name='conversation_messages')
    op.drop_index('ix_messages_created', table_name='conversation_messages')
    op.drop_table('conversation_messages')
    op.drop_index('ix_sessions_status', table_name='conversation_sessions')
    op.drop_index('ix_sessions_risk', table_name='conversation_sessions')
    op.drop_index('ix_sessions_agent_started', table_name='conversation_sessions')
    op.drop_index(op.f('ix_conversation_sessions_customer_id'), table_name='conversation_sessions')
    op.drop_table('conversation_sessions')
    op.drop_index('ux_voice_agents_api_key_hash', table_name='voice_agents')
    op.drop_index('ux_voice_agents_agent_key', table_name='voice_agents')
    op.drop_index(op.f('ix_voice_agents_created_by'), table_name='voice_agents')
    op.drop_table('voice_agents')
    op.drop_index(op.f('ix_system_settings_updated_by'), table_name='system_settings')
    op.drop_table('system_settings')
    op.drop_index('ux_policy_versions_one_active', table_name='policy_versions', postgresql_where=sa.text("status = 'ACTIVE'"))
    op.drop_index(op.f('ix_policy_versions_created_by'), table_name='policy_versions')
    op.drop_index(op.f('ix_policy_versions_activated_by'), table_name='policy_versions')
    op.drop_table('policy_versions')
    op.drop_index('ux_users_username_lower', table_name='users')
    op.drop_index('ux_users_email', table_name='users')
    op.drop_index(op.f('ix_users_role_id'), table_name='users')
    op.drop_table('users')
    op.drop_index('ux_sim_accounts_account_ref', table_name='sim_accounts')
    op.drop_index('ix_sim_accounts_customer', table_name='sim_accounts')
    op.drop_table('sim_accounts')
    op.drop_index(op.f('ix_role_permissions_permission_id'), table_name='role_permissions')
    op.drop_table('role_permissions')
    op.drop_index('ux_sim_customers_customer_ref', table_name='sim_customers')
    op.drop_table('sim_customers')
    op.drop_table('security_policies')
    op.drop_table('roles')
    op.drop_table('permissions')
    op.drop_table('model_metadata')
    op.drop_index('ux_evaluation_runs_run_ref', table_name='evaluation_runs')
    op.drop_table('evaluation_runs')
    op.drop_index('ux_audit_logs_seq', table_name='audit_logs')
    op.drop_index('ix_audit_occurred', table_name='audit_logs')
    op.drop_index('ix_audit_entity', table_name='audit_logs')
    op.drop_index('ix_audit_action', table_name='audit_logs')
    op.drop_table('audit_logs')
    # ### end Alembic commands ###

    # Dropping audit_logs has already removed its triggers, so the function can go now.
    op.execute("DROP FUNCTION voxguard_reject_audit_mutation()")
    op.execute("DROP SEQUENCE incident_ref_seq")
