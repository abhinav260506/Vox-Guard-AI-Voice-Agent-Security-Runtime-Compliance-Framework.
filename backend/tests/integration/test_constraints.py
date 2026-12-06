"""Constraint tests: foreign keys, unique keys, check constraints and the append-only audit log.

Every test runs in a transaction that is rolled back. An expected failure runs inside a savepoint, so the
transaction survives it. Each assertion matches the constraint name, so a test cannot pass on the wrong
failure.
"""

from __future__ import annotations

import re

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import AsyncConnection

from tests.integration.support import (
    ZERO_DIGEST,
    insert_agent,
    insert_audit_row,
    insert_message,
    insert_session,
    scalar,
)

SYNTHETIC_CUSTOMER_SQL = """
INSERT INTO sim_customers (customer_ref, full_name, pin_hash, contact_email, contact_phone)
VALUES (:ref, 'Synthetic Customer', :pin, :email, '+91-00000-00000')
RETURNING id
"""


async def _expect_rejected(
    connection: AsyncConnection,
    sql: str,
    params: dict[str, object],
    constraint: str,
    error: type[Exception] = IntegrityError,
) -> None:
    with pytest.raises(error, match=constraint):
        async with connection.begin_nested():
            await connection.execute(text(sql), params)


async def _insert_customer(connection: AsyncConnection, ref: str) -> int:
    return int(
        await scalar(
            connection,
            SYNTHETIC_CUSTOMER_SQL,
            {"ref": ref, "pin": ZERO_DIGEST, "email": "customer@example.invalid"},
        )
    )


# Foreign keys and unique keys


async def test_message_must_belong_to_an_existing_session(db: AsyncConnection) -> None:
    await _expect_rejected(
        db,
        """
        INSERT INTO conversation_messages
            (session_id, sequence_no, role, content_redacted, content_fingerprint, occurred_at)
        VALUES (999999999, 1, 'USER', '[REDACTED]', :digest, now())
        """,
        {"digest": ZERO_DIGEST},
        "fk_conversation_messages_session_id",
    )


async def test_session_reference_is_unique_per_agent_only(db: AsyncConnection) -> None:
    first = await insert_agent(db, "agent-ref-first")
    second = await insert_agent(db, "agent-ref-second")
    await insert_session(db, first, "SESSION-A")
    # The same reference is allowed for a different agent.
    await insert_session(db, second, "SESSION-A")
    await _expect_rejected(
        db,
        """
        INSERT INTO conversation_sessions (session_ref, agent_id, channel, status, auth_level, started_at)
        VALUES ('SESSION-A', :agent, 'VOICE', 'ACTIVE', 'NONE', now())
        """,
        {"agent": first},
        "uq_conversation_sessions_agent_ref",
    )


async def test_message_sequence_is_unique_within_a_session(db: AsyncConnection) -> None:
    agent = await insert_agent(db, "agent-sequence")
    session = await insert_session(db, agent, "SESSION-SEQ")
    await insert_message(db, session, 1)
    with pytest.raises(IntegrityError, match="uq_conversation_messages_session_sequence"):
        async with db.begin_nested():
            await insert_message(db, session, 1)


async def test_agent_keys_are_unique(db: AsyncConnection) -> None:
    await insert_agent(db, "agent-unique-key")
    await _expect_rejected(
        db,
        """
        INSERT INTO voice_agents (agent_key, name, profile, channel, api_key_prefix, api_key_hash, status)
        VALUES ('agent-unique-key', 'Copy', 'EXTERNAL', 'VOICE', 'vgk_copy0001', :digest, 'ACTIVE')
        """,
        {"digest": ZERO_DIGEST},
        "ux_voice_agents_agent_key",
    )


# Check constraints


async def test_message_role_must_be_a_documented_value(db: AsyncConnection) -> None:
    agent = await insert_agent(db, "agent-role")
    session = await insert_session(db, agent, "SESSION-ROLE")
    await _expect_rejected(
        db,
        """
        INSERT INTO conversation_messages
            (session_id, sequence_no, role, content_redacted, content_fingerprint, occurred_at)
        VALUES (:session, 1, 'HUMAN', '[REDACTED]', :digest, now())
        """,
        {"session": session, "digest": ZERO_DIGEST},
        "ck_conversation_messages_role_valid",
    )


async def test_agent_profile_must_be_a_documented_value(db: AsyncConnection) -> None:
    await _expect_rejected(
        db,
        """
        INSERT INTO voice_agents (agent_key, name, profile, channel, api_key_prefix, api_key_hash, status)
        VALUES ('agent-rogue', 'Rogue', 'ROGUE', 'VOICE', 'vgk_rogue001', :digest, 'ACTIVE')
        """,
        {"digest": ZERO_DIGEST},
        "ck_voice_agents_profile_valid",
    )


async def test_user_email_must_be_lower_case(db: AsyncConnection) -> None:
    await _expect_rejected(
        db,
        """
        INSERT INTO users (username, email, password_hash, role_id)
        VALUES ('case.test', 'Mixed.Case@example.org', 'not-a-real-hash',
                (SELECT id FROM roles WHERE name = 'AUDITOR'))
        """,
        {},
        "ck_users_email_lowercase",
    )


async def test_incident_resolution_requires_a_note(db: AsyncConnection) -> None:
    await _expect_rejected(
        db,
        """
        INSERT INTO security_incidents
            (title, summary, category, severity, status, first_seen_at, last_seen_at)
        VALUES ('Test incident', 'Templated summary', 'JAILBREAK', 'HIGH', 'RESOLVED', now(), now())
        """,
        {},
        "ck_security_incidents_resolution_required",
    )


async def test_incident_reference_comes_from_the_sequence(db: AsyncConnection) -> None:
    reference = await scalar(
        db,
        """
        INSERT INTO security_incidents
            (title, summary, category, severity, status, first_seen_at, last_seen_at)
        VALUES ('Test incident', 'Templated summary', 'JAILBREAK', 'HIGH', 'OPEN', now(), now())
        RETURNING incident_ref
        """,
    )
    assert re.fullmatch(r"VG-INC-\d{6}", reference), reference


async def test_denied_tool_call_can_never_be_recorded_as_executed(db: AsyncConnection) -> None:
    await _expect_rejected(
        db,
        """
        INSERT INTO tool_invocations (tool_name, arguments_redacted, decision, status)
        VALUES ('transfer_funds', '{}'::jsonb, 'DENY', 'EXECUTED')
        """,
        {},
        "ck_tool_invocations_denied_is_not_executed",
    )
    # A denied call that was blocked is valid.
    await db.execute(
        text(
            """
            INSERT INTO tool_invocations (tool_name, arguments_redacted, decision, status)
            VALUES ('transfer_funds', '{}'::jsonb, 'DENY', 'BLOCKED')
            """
        )
    )


async def test_ledger_balance_cannot_go_negative(db: AsyncConnection) -> None:
    customer = await _insert_customer(db, "CUST-TEST-0001")
    await _expect_rejected(
        db,
        """
        INSERT INTO sim_accounts (account_ref, customer_id, currency, balance_minor, status)
        VALUES ('ACC-TEST-0001', :customer, 'INR', -1, 'ACTIVE')
        """,
        {"customer": customer},
        "ck_sim_accounts_balance_non_negative",
    )


async def test_ledger_transfer_needs_at_least_one_account(db: AsyncConnection) -> None:
    await _expect_rejected(
        db,
        """
        INSERT INTO sim_transactions (transaction_ref, from_account_id, to_account_id, amount_minor, currency)
        VALUES ('TX-TEST-0001', NULL, NULL, 100, 'INR')
        """,
        {},
        "ck_sim_transactions_has_endpoint",
    )


async def test_ledger_transfer_cannot_move_money_to_the_same_account(db: AsyncConnection) -> None:
    customer = await _insert_customer(db, "CUST-TEST-0002")
    account = await scalar(
        db,
        """
        INSERT INTO sim_accounts (account_ref, customer_id, currency, balance_minor, status)
        VALUES ('ACC-TEST-0002', :customer, 'INR', 500, 'ACTIVE')
        RETURNING id
        """,
        {"customer": customer},
    )
    await _expect_rejected(
        db,
        """
        INSERT INTO sim_transactions (transaction_ref, from_account_id, to_account_id, amount_minor, currency)
        VALUES ('TX-TEST-0002', :account, :account, 10, 'INR')
        """,
        {"account": account},
        "ck_sim_transactions_distinct_accounts",
    )


async def test_simulated_customers_can_only_have_synthetic_contacts(db: AsyncConnection) -> None:
    await _expect_rejected(
        db,
        SYNTHETIC_CUSTOMER_SQL,
        {"ref": "CUST-TEST-0003", "pin": ZERO_DIGEST, "email": "someone@gmail.com"},
        "ck_sim_customers_synthetic_contact_only",
    )


async def test_evaluation_run_finish_time_matches_its_status(db: AsyncConnection) -> None:
    await _expect_rejected(
        db,
        """
        INSERT INTO evaluation_runs (run_ref, dataset_sha256, code_revision, status, started_at, finished_at)
        VALUES ('EVAL-TEST-0001', :digest, 'untracked', 'RUNNING', now(), now())
        """,
        {"digest": ZERO_DIGEST},
        "ck_evaluation_runs_finished_matches_status",
    )


async def test_siem_severity_must_map_to_its_numeric_value(db: AsyncConnection) -> None:
    await _expect_rejected(
        db,
        """
        INSERT INTO siem_events
            (event_uuid, event_time, event_type, category, severity, severity_numeric, rule_refs, payload,
             export_status)
        VALUES (gen_random_uuid(), now(), 'DETECTION', 'JAILBREAK', 'HIGH', 2, '[]'::jsonb, '{}'::jsonb,
                'PENDING')
        """,
        {},
        "ck_siem_events_severity_mapping",
    )


# Append-only audit log (SI-05)


async def test_application_role_cannot_update_audit_rows(db: AsyncConnection) -> None:
    await insert_audit_row(db, seq=1001)
    with pytest.raises(DBAPIError, match="permission denied"):
        async with db.begin_nested():
            await db.execute(text("UPDATE audit_logs SET action = 'TAMPERED'"))


async def test_application_role_cannot_delete_audit_rows(db: AsyncConnection) -> None:
    await insert_audit_row(db, seq=1002)
    with pytest.raises(DBAPIError, match="permission denied"):
        async with db.begin_nested():
            await db.execute(text("DELETE FROM audit_logs"))


async def test_trigger_rejects_update_even_for_the_owner_role(owner_db: AsyncConnection) -> None:
    await insert_audit_row(owner_db, seq=1003)
    with pytest.raises(DBAPIError, match="append-only"):
        async with owner_db.begin_nested():
            await owner_db.execute(text("UPDATE audit_logs SET action = 'TAMPERED'"))


async def test_trigger_rejects_delete_even_for_the_owner_role(owner_db: AsyncConnection) -> None:
    await insert_audit_row(owner_db, seq=1004)
    with pytest.raises(DBAPIError, match="append-only"):
        async with owner_db.begin_nested():
            await owner_db.execute(text("DELETE FROM audit_logs"))


async def test_trigger_rejects_truncate_even_for_the_owner_role(owner_db: AsyncConnection) -> None:
    await insert_audit_row(owner_db, seq=1005)
    with pytest.raises(DBAPIError, match="append-only"):
        async with owner_db.begin_nested():
            await owner_db.execute(text("TRUNCATE audit_logs"))


async def test_application_role_holds_only_insert_and_select_on_audit_logs(db: AsyncConnection) -> None:
    granted: dict[str, bool] = {}
    for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE"):
        granted[privilege] = bool(
            await scalar(
                db,
                "SELECT has_table_privilege('voxguard_app', 'audit_logs', :privilege)",
                {"privilege": privilege},
            )
        )
    assert granted == {"SELECT": True, "INSERT": True, "UPDATE": False, "DELETE": False, "TRUNCATE": False}


# One active policy version per policy


async def test_only_one_policy_version_can_be_active(db: AsyncConnection) -> None:
    policy = await scalar(db, "SELECT id FROM security_policies WHERE policy_key = 'authorization'")
    insert_version = """
        INSERT INTO policy_versions
            (policy_id, version_number, rego_source, content_sha256, status, activated_at)
        VALUES (:policy, :version, 'package voxguard.authorization', :digest, 'ACTIVE', now())
    """
    await db.execute(text(insert_version), {"policy": policy, "version": 1, "digest": ZERO_DIGEST})
    await _expect_rejected(
        db,
        insert_version,
        {"policy": policy, "version": 2, "digest": ZERO_DIGEST},
        "ux_policy_versions_one_active",
    )
