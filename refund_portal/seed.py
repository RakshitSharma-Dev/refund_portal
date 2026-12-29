"""Demo seeding and payment insertion helpers."""

from __future__ import annotations

import secrets
import sqlite3

from .db import write_transaction
from .services import (
    ConflictError,
    DomainError,
    _parse_amount,
    _require_text,
    create_user,
)
from .util import SUPPORTED_CURRENCIES, utc_now_iso


def insert_payment(
    conn: sqlite3.Connection,
    *,
    payment_id: str,
    merchant_id: int,
    amount_minor: object,
    currency: str,
    description: object,
) -> sqlite3.Row:
    payment_id = _require_text(payment_id, "Payment ID", 1, 64)
    amount = _parse_amount(amount_minor, "Payment amount")
    currency = (currency or "").strip().upper()
    if currency not in SUPPORTED_CURRENCIES:
        raise DomainError("Currency must be USD, INR, or EUR.")
    description_clean = _require_text(description, "Description", 1, 200)
    now = utc_now_iso()
    with write_transaction(conn):
        merchant = conn.execute("SELECT * FROM users WHERE id = ?", (merchant_id,)).fetchone()
        if merchant is None or merchant["role"] != "merchant":
            raise DomainError("Payments must belong to an existing merchant.")
        try:
            conn.execute(
                """
                INSERT INTO payments
                    (id, merchant_id, amount_minor, refunded_amount_minor, currency, description, created_at)
                VALUES (?, ?, ?, 0, ?, ?, ?)
                """,
                (payment_id, merchant_id, amount, currency, description_clean, now),
            )
        except sqlite3.IntegrityError as exc:
            raise ConflictError("A payment with that ID already exists.") from exc
    return conn.execute("SELECT * FROM payments WHERE id = ?", (payment_id,)).fetchone()


def seed_demo(conn: sqlite3.Connection, *, password: str | None = None) -> dict:
    """Create demo accounts and payments if the database has no users."""
    if conn.execute("SELECT COUNT(*) AS n FROM users").fetchone()["n"] > 0:
        return {"created": False, "accounts": [], "payments": 0}

    specs = [
        ("merchant@demo.local", "Maya Merchant", "merchant"),
        ("merchant2@demo.local", "Noah Merchant", "merchant"),
        ("support@demo.local", "Sam Support", "support"),
        ("admin@demo.local", "Avery Admin", "admin"),
    ]
    accounts = []
    for email, display_name, role in specs:
        account_password = password or secrets.token_urlsafe(12)
        create_user(
            conn,
            email=email,
            display_name=display_name,
            role=role,
            password=account_password,
        )
        accounts.append(
            {"email": email, "display_name": display_name, "role": role, "password": account_password}
        )

    merchant_one = conn.execute("SELECT id FROM users WHERE email = ?", ("merchant@demo.local",)).fetchone()["id"]
    merchant_two = conn.execute("SELECT id FROM users WHERE email = ?", ("merchant2@demo.local",)).fetchone()["id"]
    payments = [
        ("pay_demo_001", merchant_one, 2500000, "INR", "Invoice INV-1042 - design services"),
        ("pay_demo_002", merchant_one, 400000, "INR", "Invoice INV-1043 - monthly hosting"),
        ("pay_demo_003", merchant_one, 800000, "INR", "Invoice INV-1044 - hardware bundle"),
        ("pay_demo_004", merchant_two, 900000, "INR", "Invoice INV-2001 - consulting"),
        ("pay_demo_005", merchant_one, 250000, "USD", "Invoice INV-1045 - US retainer"),
    ]
    for payment_id, merchant_id, amount, currency, description in payments:
        insert_payment(
            conn,
            payment_id=payment_id,
            merchant_id=merchant_id,
            amount_minor=amount,
            currency=currency,
            description=description,
        )
    return {"created": True, "accounts": accounts, "payments": len(payments)}
