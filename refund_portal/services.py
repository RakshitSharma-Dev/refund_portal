"""Business logic for users, refunds, evidence, settings, and login throttling."""

from __future__ import annotations

import hashlib
import re
import sqlite3
import string
import uuid
from pathlib import Path

from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from .audit import append_audit
from .db import write_transaction
from .util import (
    SUPPORTED_CURRENCIES,
    cutoff_iso,
    format_money,
    short_id,
    utc_now_iso,
)

ROLES = ("merchant", "support", "admin")
PENDING_STATUSES = ("PENDING_SUPPORT", "PENDING_ADMIN")
MAX_LIMIT_MINOR = 1_000_000_000_000
MAX_EVIDENCE_BYTES = 2 * 1024 * 1024

EXTENSION_TYPES = {
    ".pdf": "application/pdf",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
}

# Used to keep failed-login timing similar whether or not the email exists.
_DUMMY_HASH = generate_password_hash("timing-equalizer-not-a-password", method="scrypt")


class DomainError(Exception):
    status_code = 400

    def __init__(self, message: str, status_code: int | None = None):
        super().__init__(message)
        self.message = message
        if status_code is not None:
            self.status_code = status_code


class NotFoundError(DomainError):
    status_code = 404


class ForbiddenError(DomainError):
    status_code = 403


class ConflictError(DomainError):
    status_code = 409


# ---------------------------------------------------------------------------
# Input helpers
# ---------------------------------------------------------------------------


def normalize_email(value: str | None) -> str:
    return (value or "").strip().lower()


def _valid_email(email: str) -> bool:
    return bool(re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email)) and len(email) <= 254


def _require_text(value: object, field: str, min_len: int, max_len: int) -> str:
    if not isinstance(value, str):
        raise DomainError(f"{field} is required.")
    cleaned = value.strip()
    if len(cleaned) < min_len:
        raise DomainError(f"{field} must be at least {min_len} characters.")
    if len(cleaned) > max_len:
        raise DomainError(f"{field} must be at most {max_len} characters.")
    return cleaned


def _parse_amount(value: object, field: str, *, allow_zero: bool = False) -> int:
    if isinstance(value, bool) or value is None:
        raise DomainError(f"{field} must be a whole number of minor units.")
    if isinstance(value, int):
        number = value
    elif isinstance(value, str) and value.strip().lstrip("+-").isdigit():
        number = int(value.strip())
    else:
        raise DomainError(f"{field} must be a whole number of minor units.")
    minimum = 0 if allow_zero else 1
    if number < minimum:
        raise DomainError(f"{field} must be at least {minimum}.")
    if number > MAX_LIMIT_MINOR:
        raise DomainError(f"{field} is too large.")
    return number


def _parse_optional_note(value: object, field: str = "Decision note") -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise DomainError(f"{field} must be text.")
    cleaned = value.strip()
    if len(cleaned) > 2000:
        raise DomainError(f"{field} must be at most 2000 characters.")
    return cleaned or None


# ---------------------------------------------------------------------------
# Users and authentication
# ---------------------------------------------------------------------------


def create_user(
    conn: sqlite3.Connection,
    *,
    email: str,
    display_name: str,
    role: str,
    password: str,
) -> sqlite3.Row:
    normalized = normalize_email(email)
    if not _valid_email(normalized):
        raise DomainError("Enter a valid email address.")
    name = _require_text(display_name, "Display name", 1, 80)
    if role not in ROLES:
        raise DomainError("Role must be merchant, support, or admin.")
    if not isinstance(password, str) or len(password) < 12:
        raise DomainError("Password must be at least 12 characters.")
    if len(password) > 256:
        raise DomainError("Password must be at most 256 characters.")
    password_hash = generate_password_hash(password, method="scrypt")
    now = utc_now_iso()
    try:
        with write_transaction(conn):
            existing = conn.execute("SELECT 1 FROM users WHERE email = ?", (normalized,)).fetchone()
            if existing is not None:
                raise ConflictError("A user with that email already exists.")
            conn.execute(
                """
                INSERT INTO users (email, display_name, role, password_hash, is_active, created_at)
                VALUES (?, ?, ?, ?, 1, ?)
                """,
                (normalized, name, role, password_hash, now),
            )
    except sqlite3.IntegrityError as exc:
        raise ConflictError("A user with that email already exists.") from exc
    return conn.execute("SELECT * FROM users WHERE email = ?", (normalized,)).fetchone()


def get_user_by_id(conn: sqlite3.Connection, user_id: int) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def authenticate_user(conn: sqlite3.Connection, email: str, password: str) -> sqlite3.Row | None:
    normalized = normalize_email(email)
    candidate = password if isinstance(password, str) else ""
    if not normalized or len(normalized) > 254 or len(candidate) > 256:
        check_password_hash(_DUMMY_HASH, candidate[:256] or "x")
        return None
    row = conn.execute("SELECT * FROM users WHERE email = ?", (normalized,)).fetchone()
    if row is None or not row["is_active"]:
        check_password_hash(_DUMMY_HASH, candidate or "x")
        return None
    if check_password_hash(row["password_hash"], candidate):
        return row
    return None


def _login_key(email: str | None) -> str:
    return normalize_email(email)[:254] or "unknown"


def login_rate_limited(
    conn: sqlite3.Connection, email: str, ip_address: str, max_attempts: int, window_seconds: int
) -> bool:
    row = conn.execute(
        """
        SELECT COUNT(*) AS failures
        FROM login_attempts
        WHERE email = ? AND ip_address = ? AND success = 0 AND attempted_at >= ?
        """,
        (_login_key(email), ip_address, cutoff_iso(window_seconds)),
    ).fetchone()
    return int(row["failures"]) >= max_attempts


def record_login_attempt(
    conn: sqlite3.Connection, email: str, ip_address: str, *, success: bool
) -> None:
    with write_transaction(conn):
        conn.execute(
            "INSERT INTO login_attempts (email, ip_address, attempted_at, success) VALUES (?, ?, ?, ?)",
            (_login_key(email), ip_address, utc_now_iso(), 1 if success else 0),
        )
        conn.execute("DELETE FROM login_attempts WHERE attempted_at < ?", (cutoff_iso(86400),))


# ---------------------------------------------------------------------------
# Payments and reads
# ---------------------------------------------------------------------------

_PAYMENT_SELECT = """
    SELECT p.id, p.merchant_id, p.amount_minor, p.refunded_amount_minor,
           p.currency, p.description, p.created_at,
           COALESCE((
               SELECT SUM(r.amount_minor) FROM refunds r
               WHERE r.payment_id = p.id AND r.status IN ('PENDING_SUPPORT', 'PENDING_ADMIN')
           ), 0) AS pending_minor,
           p.amount_minor - p.refunded_amount_minor - COALESCE((
               SELECT SUM(r.amount_minor) FROM refunds r
               WHERE r.payment_id = p.id AND r.status IN ('PENDING_SUPPORT', 'PENDING_ADMIN')
           ), 0) AS available_minor
    FROM payments p
"""

_REFUND_DETAIL_SELECT = """
    SELECT r.*, p.description AS payment_description, p.amount_minor AS payment_amount_minor,
           m.display_name AS merchant_name, m.email AS merchant_email,
           fa.display_name AS first_approver_name, sa.display_name AS second_approver_name,
           e.id AS evidence_id, e.original_name AS evidence_name,
           e.content_type AS evidence_content_type, e.size_bytes AS evidence_size,
           e.sha256 AS evidence_sha256
    FROM refunds r
    JOIN payments p ON p.id = r.payment_id
    JOIN users m ON m.id = r.merchant_id
    LEFT JOIN users fa ON fa.id = r.first_approver_id
    LEFT JOIN users sa ON sa.id = r.second_approver_id
    LEFT JOIN refund_evidence e ON e.refund_id = r.id
"""


def get_payment_for_merchant(
    conn: sqlite3.Connection, payment_id: str, merchant_id: int
) -> sqlite3.Row | None:
    return conn.execute(
        _PAYMENT_SELECT + " WHERE p.id = ? AND p.merchant_id = ?",
        (payment_id, merchant_id),
    ).fetchone()


def list_payments_for_merchant(conn: sqlite3.Connection, merchant_id: int) -> list[sqlite3.Row]:
    return conn.execute(
        _PAYMENT_SELECT + " WHERE p.merchant_id = ? ORDER BY p.created_at DESC, p.id DESC",
        (merchant_id,),
    ).fetchall()


def list_refunds_for_merchant(conn: sqlite3.Connection, merchant_id: int) -> list[sqlite3.Row]:
    return conn.execute(
        """
        SELECT r.*, p.description AS payment_description
        FROM refunds r
        JOIN payments p ON p.id = r.payment_id
        WHERE r.merchant_id = ?
        ORDER BY r.created_at DESC, r.id DESC
        """,
        (merchant_id,),
    ).fetchall()


def get_refund(conn: sqlite3.Connection, refund_id: str) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM refunds WHERE id = ?", (refund_id,)).fetchone()


def get_refund_detail(conn: sqlite3.Connection, refund_id: str) -> sqlite3.Row | None:
    return conn.execute(_REFUND_DETAIL_SELECT + " WHERE r.id = ?", (refund_id,)).fetchone()


def list_staff_queue(conn: sqlite3.Connection, status: str) -> list[sqlite3.Row]:
    if status not in PENDING_STATUSES:
        raise ValueError("invalid queue status")
    return conn.execute(
        _REFUND_DETAIL_SELECT + " WHERE r.status = ? ORDER BY r.created_at ASC, r.id ASC",
        (status,),
    ).fetchall()


def get_support_limit(conn: sqlite3.Connection) -> int:
    row = conn.execute(
        "SELECT value FROM settings WHERE key = 'support_approval_limit_minor'"
    ).fetchone()
    if row is None:
        return 500000
    try:
        return int(row["value"])
    except (TypeError, ValueError):
        return 500000


# ---------------------------------------------------------------------------
# Evidence validation
# ---------------------------------------------------------------------------


def _sniff_content_type(data: bytes) -> str | None:
    if data.startswith(b"%PDF-"):
        return "application/pdf"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    return None


def validate_evidence(
    filename: str | None,
    declared_content_type: str | None,
    data: bytes,
    *,
    max_bytes: int = MAX_EVIDENCE_BYTES,
) -> dict:
    if not data:
        raise DomainError("Evidence file is empty.")
    if len(data) > max_bytes:
        raise DomainError("Evidence file exceeds the 2 MB size limit.")  # 2,097,152 bytes by default

    raw_name = (filename or "").replace("\\", "/").rsplit("/", 1)[-1].strip()
    raw_name = raw_name.replace("\x00", "")
    extension = Path(raw_name).suffix.lower()
    if extension not in EXTENSION_TYPES:
        raise DomainError("Only PDF, PNG, or JPG evidence files are allowed.")

    sniffed = _sniff_content_type(data)
    expected_type = EXTENSION_TYPES[extension]
    if sniffed is None or sniffed != expected_type:
        raise DomainError("File contents do not match the allowed evidence formats.")

    declared = (declared_content_type or "").split(";")[0].strip().lower()
    if declared not in ("", "application/octet-stream", expected_type):
        raise DomainError("Evidence content type does not match its contents.")

    safe_name = secure_filename(raw_name) or f"evidence{extension}"
    if len(safe_name) > 120:
        safe_name = Path(safe_name).stem[: 120 - len(extension)] + extension

    return {
        "original_name": safe_name,
        "stored_name": uuid.uuid4().hex + extension,
        "content_type": expected_type,
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "data": data,
    }


# ---------------------------------------------------------------------------
# Refund creation and decisions
# ---------------------------------------------------------------------------


def _refund_label(refund: sqlite3.Row) -> str:
    return f"Refund {short_id(refund['id'])} for {format_money(refund['amount_minor'], refund['currency'])}"


def create_refund(
    conn: sqlite3.Connection,
    *,
    actor: sqlite3.Row,
    payment_id: str,
    amount_minor: object,
    reason: object,
    idempotency_key: object,
    evidence: tuple[str | None, str | None, bytes] | None = None,
    upload_dir: str | Path,
    max_evidence_bytes: int = MAX_EVIDENCE_BYTES,
) -> tuple[sqlite3.Row, bool]:
    """Create a refund request. Returns (refund_detail, was_created)."""
    if actor["role"] != "merchant":
        raise ForbiddenError("Only merchants can create refund requests.")

    amount = _parse_amount(amount_minor, "Refund amount")
    reason_clean = _require_text(reason, "Reason", 5, 2000)
    key = _require_text(idempotency_key, "Idempotency key", 8, 128)
    if any(ch not in string.ascii_letters + string.digits + "-_" for ch in key):
        raise DomainError("Idempotency key contains invalid characters.")

    evidence_info = None
    if evidence is not None:
        filename, declared_type, data = evidence
        evidence_info = validate_evidence(
            filename, declared_type, data, max_bytes=max_evidence_bytes
        )

    target_id: str | None = None
    created = False
    stored_path: Path | None = None
    now = utc_now_iso()

    try:
        with write_transaction(conn):
            payment = conn.execute(
                "SELECT * FROM payments WHERE id = ?", (payment_id,)
            ).fetchone()
            if payment is None or payment["merchant_id"] != actor["id"]:
                raise NotFoundError("Payment not found.")

            existing = conn.execute(
                "SELECT * FROM refunds WHERE merchant_id = ? AND idempotency_key = ?",
                (actor["id"], key),
            ).fetchone()
            if existing is not None:
                same_request = (
                    existing["payment_id"] == payment_id
                    and existing["amount_minor"] == amount
                    and existing["reason"] == reason_clean
                )
                if not same_request:
                    raise ConflictError(
                        "This idempotency key was already used for a different refund request."
                    )
                target_id = existing["id"]
                created = False
            else:
                pending = conn.execute(
                    """
                    SELECT COALESCE(SUM(amount_minor), 0) AS pending_minor
                    FROM refunds
                    WHERE payment_id = ? AND status IN ('PENDING_SUPPORT', 'PENDING_ADMIN')
                    """,
                    (payment["id"],),
                ).fetchone()["pending_minor"]
                available = (
                    payment["amount_minor"] - payment["refunded_amount_minor"] - pending
                )
                if amount > available:
                    raise DomainError(
                        "Refund amount exceeds the remaining refundable amount of "
                        f"{format_money(max(available, 0), payment['currency'])}."
                    )

                refund_id = uuid.uuid4().hex
                conn.execute(
                    """
                    INSERT INTO refunds
                        (id, payment_id, merchant_id, amount_minor, currency, reason, status,
                         idempotency_key, created_by, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, 'PENDING_SUPPORT', ?, ?, ?, ?)
                    """,
                    (
                        refund_id,
                        payment["id"],
                        actor["id"],
                        amount,
                        payment["currency"],
                        reason_clean,
                        key,
                        actor["id"],
                        now,
                        now,
                    ),
                )

                if evidence_info is not None:
                    upload_path = Path(upload_dir)
                    upload_path.mkdir(parents=True, exist_ok=True)
                    stored_path = upload_path / evidence_info["stored_name"]
                    stored_path.write_bytes(evidence_info["data"])
                    conn.execute(
                        """
                        INSERT INTO refund_evidence
                            (id, refund_id, original_name, stored_name, content_type,
                             size_bytes, sha256, uploaded_by, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            uuid.uuid4().hex,
                            refund_id,
                            evidence_info["original_name"],
                            evidence_info["stored_name"],
                            evidence_info["content_type"],
                            evidence_info["size_bytes"],
                            evidence_info["sha256"],
                            actor["id"],
                            now,
                        ),
                    )

                append_audit(
                    conn,
                    actor_id=actor["id"],
                    actor_role=actor["role"],
                    action="refund.created",
                    entity_type="refund",
                    entity_id=refund_id,
                    summary=(
                        f"Merchant requested a refund of "
                        f"{format_money(amount, payment['currency'])} for payment "
                        f"{short_id(payment['id'])}."
                    ),
                    metadata={
                        "payment_id": payment["id"],
                        "amount_minor": amount,
                        "currency": payment["currency"],
                        "has_evidence": bool(evidence_info),
                    },
                )
                target_id = refund_id
                created = True
    except BaseException:
        if stored_path is not None:
            try:
                stored_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise

    detail = get_refund_detail(conn, target_id)
    if detail is None:
        raise RuntimeError("Refund disappeared after creation")
    return detail, created


def _process_refund(
    conn: sqlite3.Connection,
    *,
    refund: sqlite3.Row,
    actor: sqlite3.Row,
    first_approver_id: int | None,
    second_approver_id: int | None,
    decision_note: str | None,
    stage: str,
    expected_status: str,
) -> sqlite3.Row:
    now = utc_now_iso()
    payment_update = conn.execute(
        """
        UPDATE payments
        SET refunded_amount_minor = refunded_amount_minor + ?
        WHERE id = ? AND refunded_amount_minor + ? <= amount_minor
        """,
        (refund["amount_minor"], refund["payment_id"], refund["amount_minor"]),
    )
    if payment_update.rowcount != 1:
        raise ConflictError("Refund cannot be processed because it exceeds the captured amount.")

    refund_update = conn.execute(
        """
        UPDATE refunds
        SET status = 'PROCESSED',
            first_approver_id = ?,
            second_approver_id = ?,
            decision_note = COALESCE(?, decision_note),
            processed_at = ?,
            updated_at = ?
        WHERE id = ? AND status = ?
        """,
        (
            first_approver_id,
            second_approver_id,
            decision_note,
            now,
            now,
            refund["id"],
            expected_status,
        ),
    )
    if refund_update.rowcount != 1:
        raise ConflictError("This refund is no longer awaiting that approval.")

    append_audit(
        conn,
        actor_id=actor["id"],
        actor_role=actor["role"],
        action="refund.approved",
        entity_type="refund",
        entity_id=refund["id"],
        summary=f"{stage.title()} approved and processed {_refund_label(refund)}.",
        metadata={
            "stage": stage,
            "amount_minor": refund["amount_minor"],
            "currency": refund["currency"],
            "payment_id": refund["payment_id"],
        },
    )
    updated = get_refund_detail(conn, refund["id"])
    if updated is None:
        raise RuntimeError("Refund disappeared after approval")
    return updated


def approve_refund(
    conn: sqlite3.Connection,
    *,
    actor: sqlite3.Row,
    refund_id: str,
    decision_note: object = None,
) -> tuple[sqlite3.Row, str]:
    if actor["role"] not in ("support", "admin"):
        raise ForbiddenError("Only support agents and admins can approve refunds.")
    note = _parse_optional_note(decision_note, "Approval note")

    with write_transaction(conn):
        refund = get_refund(conn, refund_id)
        if refund is None:
            raise NotFoundError("Refund not found.")

        if actor["role"] == "support":
            if refund["status"] != "PENDING_SUPPORT":
                raise ConflictError("This refund is not awaiting support approval.")
            limit = get_support_limit(conn)
            if refund["amount_minor"] <= limit:
                updated = _process_refund(
                    conn,
                    refund=refund,
                    actor=actor,
                    first_approver_id=actor["id"],
                    second_approver_id=None,
                    decision_note=note,
                    stage="support",
                    expected_status="PENDING_SUPPORT",
                )
                return updated, "Refund approved and processed."

            now = utc_now_iso()
            cur = conn.execute(
                """
                UPDATE refunds
                SET status = 'PENDING_ADMIN',
                    first_approver_id = ?,
                    decision_note = COALESCE(?, decision_note),
                    updated_at = ?
                WHERE id = ? AND status = 'PENDING_SUPPORT'
                """,
                (actor["id"], note, now, refund["id"]),
            )
            if cur.rowcount != 1:
                raise ConflictError("This refund is no longer awaiting support approval.")
            append_audit(
                conn,
                actor_id=actor["id"],
                actor_role=actor["role"],
                action="refund.forwarded_to_admin",
                entity_type="refund",
                entity_id=refund["id"],
                summary=(
                    f"Support approved {_refund_label(refund)} and forwarded it to an admin "
                    "for second approval."
                ),
                metadata={
                    "stage": "support",
                    "amount_minor": refund["amount_minor"],
                    "currency": refund["currency"],
                    "payment_id": refund["payment_id"],
                    "limit_minor": limit,
                },
            )
            updated = get_refund_detail(conn, refund["id"])
            if updated is None:
                raise RuntimeError("Refund disappeared after forwarding")
            return updated, "Support approval recorded. Admin approval is now required."

        # Admin can only perform the second approval, never the first.
        if refund["status"] != "PENDING_ADMIN":
            raise ConflictError("This refund is not awaiting admin approval.")
        if refund["first_approver_id"] == actor["id"]:
            raise ConflictError("A second, different approver is required.")
        updated = _process_refund(
            conn,
            refund=refund,
            actor=actor,
            first_approver_id=refund["first_approver_id"],
            second_approver_id=actor["id"],
            decision_note=note,
            stage="admin",
            expected_status="PENDING_ADMIN",
        )
        return updated, "Admin approval recorded and refund processed."


def reject_refund(
    conn: sqlite3.Connection,
    *,
    actor: sqlite3.Row,
    refund_id: str,
    decision_note: object = None,
) -> tuple[sqlite3.Row, str]:
    if actor["role"] not in ("support", "admin"):
        raise ForbiddenError("Only support agents and admins can reject refunds.")
    note = _parse_optional_note(decision_note, "Rejection reason")
    expected = "PENDING_SUPPORT" if actor["role"] == "support" else "PENDING_ADMIN"
    stage = actor["role"]

    with write_transaction(conn):
        refund = get_refund(conn, refund_id)
        if refund is None:
            raise NotFoundError("Refund not found.")
        if refund["status"] != expected:
            raise ConflictError(f"This refund is not awaiting {stage} review.")

        now = utc_now_iso()
        first_approver = actor["id"] if stage == "support" else refund["first_approver_id"]
        second_approver = actor["id"] if stage == "admin" else refund["second_approver_id"]
        cur = conn.execute(
            """
            UPDATE refunds
            SET status = 'REJECTED',
                first_approver_id = ?,
                second_approver_id = ?,
                decision_note = ?,
                rejected_at = ?,
                updated_at = ?
            WHERE id = ? AND status = ?
            """,
            (first_approver, second_approver, note, now, now, refund["id"], expected),
        )
        if cur.rowcount != 1:
            raise ConflictError(f"This refund is no longer awaiting {stage} review.")

        append_audit(
            conn,
            actor_id=actor["id"],
            actor_role=actor["role"],
            action="refund.rejected",
            entity_type="refund",
            entity_id=refund["id"],
            summary=f"{stage.title()} rejected {_refund_label(refund)}.",
            metadata={
                "stage": stage,
                "amount_minor": refund["amount_minor"],
                "currency": refund["currency"],
                "payment_id": refund["payment_id"],
                "has_note": bool(note),
            },
        )
        updated = get_refund_detail(conn, refund["id"])
        if updated is None:
            raise RuntimeError("Refund disappeared after rejection")
        return updated, "Refund rejected."


def update_support_limit(
    conn: sqlite3.Connection, *, actor: sqlite3.Row, new_limit_minor: object
) -> tuple[int, int]:
    if actor["role"] != "admin":
        raise ForbiddenError("Only admins can update the approval threshold.")
    new_limit = _parse_amount(new_limit_minor, "Approval limit", allow_zero=True)

    with write_transaction(conn):
        old_limit = get_support_limit(conn)
        if new_limit == old_limit:
            return old_limit, new_limit
        conn.execute(
            """
            UPDATE settings SET value = ?
            WHERE key = 'support_approval_limit_minor'
            """,
            (str(new_limit),),
        )
        append_audit(
            conn,
            actor_id=actor["id"],
            actor_role=actor["role"],
            action="settings.limit_updated",
            entity_type="settings",
            entity_id="support_approval_limit_minor",
            summary=(
                f"Support approval limit changed from {old_limit:,} to {new_limit:,} minor units."
            ),
            metadata={"old_limit_minor": old_limit, "new_limit_minor": new_limit},
        )
    return old_limit, new_limit
