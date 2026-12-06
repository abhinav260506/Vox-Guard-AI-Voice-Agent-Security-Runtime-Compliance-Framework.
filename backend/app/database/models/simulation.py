"""Simulated banking environment (supplementary tables). Synthetic data only.

The ledger rules are enforced by constraints here and by the transfer code in Phase 10: a transfer is one row,
and a balance can never go negative.
"""

from __future__ import annotations

from sqlalchemy import CHAR, BigInteger, CheckConstraint, ForeignKey, Identity, Index, String, text
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, TimestampMixin, in_list

ACCOUNT_STATUSES = ("ACTIVE", "FROZEN")


class SimCustomer(TimestampMixin, Base):
    __tablename__ = "sim_customers"
    __table_args__ = (
        Index("ux_sim_customers_customer_ref", "customer_ref", unique=True),
        # Synthetic contact details only. The example.invalid domain can never receive mail, so no real
        # customer data can be stored here.
        CheckConstraint("right(lower(contact_email), 8) = '.invalid'", name="synthetic_contact_only"),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    customer_ref: Mapped[str] = mapped_column(String(20), nullable=False)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    pin_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    contact_email: Mapped[str] = mapped_column(String(254), nullable=False)
    contact_phone: Mapped[str] = mapped_column(String(20), nullable=False)


class SimAccount(TimestampMixin, Base):
    __tablename__ = "sim_accounts"
    __table_args__ = (
        Index("ux_sim_accounts_account_ref", "account_ref", unique=True),
        Index("ix_sim_accounts_customer", "customer_id"),
        CheckConstraint("currency = 'INR'", name="currency_inr"),
        CheckConstraint("balance_minor >= 0", name="balance_non_negative"),
        CheckConstraint(in_list("status", ACCOUNT_STATUSES), name="status_valid"),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    account_ref: Mapped[str] = mapped_column(String(20), nullable=False)
    customer_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("sim_customers.id", ondelete="RESTRICT"), nullable=False
    )
    currency: Mapped[str] = mapped_column(CHAR(3), nullable=False, server_default="INR")
    balance_minor: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default=text("0"))
    status: Mapped[str] = mapped_column(String(16), nullable=False, server_default="ACTIVE")


class SimTransaction(TimestampMixin, Base):
    __tablename__ = "sim_transactions"
    __table_args__ = (
        Index("ux_sim_transactions_transaction_ref", "transaction_ref", unique=True),
        Index("ix_sim_tx_from", "from_account_id", "created_at"),
        Index("ix_sim_tx_to", "to_account_id", "created_at"),
        Index("ix_sim_tx_invocation", "invocation_id"),
        CheckConstraint("amount_minor > 0", name="amount_positive"),
        CheckConstraint("currency = 'INR'", name="currency_inr"),
        # Deposits have no source account and withdrawals have no destination; one of the two must exist.
        CheckConstraint("from_account_id IS NOT NULL OR to_account_id IS NOT NULL", name="has_endpoint"),
        CheckConstraint(
            "from_account_id IS NULL OR to_account_id IS NULL OR from_account_id <> to_account_id",
            name="distinct_accounts",
        ),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    transaction_ref: Mapped[str] = mapped_column(String(40), nullable=False)
    from_account_id: Mapped[int | None] = mapped_column(
        BigInteger, ForeignKey("sim_accounts.id", ondelete="RESTRICT")
    )
    to_account_id: Mapped[int | None] = mapped_column(
        BigInteger, ForeignKey("sim_accounts.id", ondelete="RESTRICT")
    )
    amount_minor: Mapped[int] = mapped_column(BigInteger, nullable=False)
    currency: Mapped[str] = mapped_column(CHAR(3), nullable=False, server_default="INR")
    invocation_id: Mapped[int | None] = mapped_column(
        BigInteger, ForeignKey("tool_invocations.id", ondelete="SET NULL")
    )
