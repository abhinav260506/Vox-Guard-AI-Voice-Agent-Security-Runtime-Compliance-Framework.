"""Seed data written by the first migration must match the Python definitions exactly."""

from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.database.models.enforcement import POLICY_KEYS
from app.security.permissions import PERMISSION_DESCRIPTIONS, ROLE_DESCRIPTIONS, ROLE_PERMISSIONS


async def test_the_four_documented_roles_are_seeded(db: AsyncConnection) -> None:
    result = await db.execute(text("SELECT name FROM roles"))
    assert {row[0] for row in result} == set(ROLE_DESCRIPTIONS)


async def test_permission_catalogue_matches_the_python_definition(db: AsyncConnection) -> None:
    result = await db.execute(text("SELECT code FROM permissions"))
    assert {row[0] for row in result} == set(PERMISSION_DESCRIPTIONS)


async def test_role_permission_seed_matches_the_python_matrix(db: AsyncConnection) -> None:
    result = await db.execute(
        text(
            """
            SELECT r.name, p.code
            FROM role_permissions AS rp
            JOIN roles AS r ON r.id = rp.role_id
            JOIN permissions AS p ON p.id = rp.permission_id
            """
        )
    )
    granted: dict[str, set[str]] = {}
    for role_name, code in result:
        granted.setdefault(role_name, set()).add(code)
    assert granted == {role: set(codes) for role, codes in ROLE_PERMISSIONS.items()}


async def test_the_five_mandatory_policies_are_seeded(db: AsyncConnection) -> None:
    result = await db.execute(text("SELECT policy_key, mandatory FROM security_policies"))
    rows = {row[0]: row[1] for row in result}
    assert set(rows) == set(POLICY_KEYS)
    assert all(rows.values())
