"""Role-permission matrix: counts, the read-only viewer and deny-by-default."""

from __future__ import annotations

from app.security.permissions import (
    ADMINISTRATOR,
    AUDITOR,
    PERMISSION_DESCRIPTIONS,
    READ_ONLY_VIEWER,
    ROLE_PERMISSIONS,
    SECURITY_ANALYST,
    has_permission,
)


def test_each_role_holds_the_documented_number_of_permissions() -> None:
    assert len(ROLE_PERMISSIONS[ADMINISTRATOR]) == 19
    assert len(ROLE_PERMISSIONS[SECURITY_ANALYST]) == 14
    assert len(ROLE_PERMISSIONS[AUDITOR]) == 10
    assert len(ROLE_PERMISSIONS[READ_ONLY_VIEWER]) == 5


def test_read_only_viewer_holds_only_read_permissions() -> None:
    assert all(code.endswith(":read") for code in ROLE_PERMISSIONS[READ_ONLY_VIEWER])


def test_every_permission_used_by_a_role_is_described() -> None:
    used = set().union(*ROLE_PERMISSIONS.values())
    assert used == set(PERMISSION_DESCRIPTIONS)


def test_unknown_role_and_unknown_permission_grant_nothing() -> None:
    assert has_permission("NOBODY", "system:read") is False
    assert has_permission(AUDITOR, "users:manage") is False
    assert has_permission(ADMINISTRATOR, "no-such:permission") is False


def test_only_the_administrator_manages_users_and_agents() -> None:
    holders = {role for role, grants in ROLE_PERMISSIONS.items() if "users:manage" in grants}
    assert holders == {ADMINISTRATOR}
    holders = {role for role, grants in ROLE_PERMISSIONS.items() if "agents:manage" in grants}
    assert holders == {ADMINISTRATOR}
