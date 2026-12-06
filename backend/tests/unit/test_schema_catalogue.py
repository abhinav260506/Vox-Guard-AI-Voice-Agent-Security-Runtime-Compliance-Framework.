"""Schema catalogue checks that need no database.

They pin the table list to the design document and check the indexing convention: every foreign key column
must be the leading column of an index, a primary key or a unique constraint.
"""

from __future__ import annotations

from sqlalchemy import Table, UniqueConstraint
from sqlalchemy.dialects import postgresql

from app.database import models  # noqa: F401  (registers every table on Base.metadata)
from app.database.base import Base
from tests.schema import DOCUMENTED_TABLES


def _leading_columns(table: Table) -> set[str]:
    leading: set[str] = set()
    for index in table.indexes:
        columns = list(index.columns)
        if columns:
            leading.add(columns[0].name)
    if table.primary_key.columns:
        leading.add(list(table.primary_key.columns)[0].name)
    for constraint in table.constraints:
        if isinstance(constraint, UniqueConstraint):
            columns = list(constraint.columns)
            if columns:
                leading.add(columns[0].name)
    return leading


def test_metadata_declares_exactly_the_documented_tables() -> None:
    assert set(Base.metadata.tables) == set(DOCUMENTED_TABLES)
    assert len(DOCUMENTED_TABLES) == 25


def test_every_foreign_key_column_is_indexed() -> None:
    missing = []
    for table in Base.metadata.tables.values():
        leading = _leading_columns(table)
        for foreign_key in table.foreign_keys:
            if foreign_key.parent.name not in leading:
                missing.append(f"{table.name}.{foreign_key.parent.name}")
    assert missing == []


def test_every_table_has_utc_timestamps() -> None:
    for table in Base.metadata.tables.values():
        for column_name in ("created_at", "updated_at"):
            column = table.columns[column_name]
            assert column.nullable is False, f"{table.name}.{column_name} must be NOT NULL"
            rendered = column.type.compile(dialect=postgresql.dialect())
            assert rendered == "TIMESTAMP WITH TIME ZONE", f"{table.name}.{column_name} is {rendered}"


def test_audit_logs_keeps_the_common_timestamp_columns() -> None:
    # audit_logs keeps updated_at only to satisfy the common column convention. Its rows are never updated.
    audit = Base.metadata.tables["audit_logs"]
    assert audit.columns["updated_at"].nullable is False
