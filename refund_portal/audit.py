"""Append-only, hash-chained audit log."""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
from typing import Any

from .util import utc_now_iso

GENESIS_HASH = "0" * 64


def _metadata_json(metadata: dict[str, Any] | None) -> str:
    return json.dumps(metadata or {}, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _entry_hash(
    *,
    prev_hash: str,
    created_at: str,
    actor_id: int | None,
    actor_role: str,
    action: str,
    entity_type: str,
    entity_id: str,
    summary: str,
    metadata_json: str,
) -> str:
    canonical = json.dumps(
        {
            "prev_hash": prev_hash,
            "created_at": created_at,
            "actor_id": actor_id,
            "actor_role": actor_role,
            "action": action,
            "entity_type": entity_type,
            "entity_id": entity_id,
            "summary": summary,
            "metadata": metadata_json,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def append_audit(
    conn: sqlite3.Connection,
    *,
    actor_id: int | None,
    actor_role: str,
    action: str,
    entity_type: str,
    entity_id: str,
    summary: str,
    metadata: dict[str, Any] | None = None,
) -> None:
    """Append one entry. Must be called inside an active write transaction."""
    if not conn.in_transaction:
        raise RuntimeError("append_audit must run inside a write transaction")
    created_at = utc_now_iso()
    metadata_json = _metadata_json(metadata)
    last = conn.execute("SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1").fetchone()
    prev_hash = last["entry_hash"] if last else GENESIS_HASH
    entry_hash = _entry_hash(
        prev_hash=prev_hash,
        created_at=created_at,
        actor_id=actor_id,
        actor_role=actor_role,
        action=action,
        entity_type=entity_type,
        entity_id=entity_id,
        summary=summary,
        metadata_json=metadata_json,
    )
    conn.execute(
        """
        INSERT INTO audit_logs
            (created_at, actor_id, actor_role, action, entity_type, entity_id,
             summary, metadata, prev_hash, entry_hash)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            created_at,
            actor_id,
            actor_role,
            action,
            entity_type,
            entity_id,
            summary,
            metadata_json,
            prev_hash,
            entry_hash,
        ),
    )


def verify_audit_chain(conn: sqlite3.Connection) -> tuple[bool, str, int]:
    rows = conn.execute("SELECT * FROM audit_logs ORDER BY id ASC").fetchall()
    prev_hash = GENESIS_HASH
    for row in rows:
        if row["prev_hash"] != prev_hash:
            return False, f"Broken link at audit entry {row['id']}.", len(rows)
        expected = _entry_hash(
            prev_hash=row["prev_hash"],
            created_at=row["created_at"],
            actor_id=row["actor_id"],
            actor_role=row["actor_role"],
            action=row["action"],
            entity_type=row["entity_type"],
            entity_id=row["entity_id"],
            summary=row["summary"],
            metadata_json=row["metadata"],
        )
        if not hmac.compare_digest(row["entry_hash"], expected):
            return False, f"Hash mismatch at audit entry {row['id']}.", len(rows)
        prev_hash = row["entry_hash"]
    if not rows:
        return True, "No audit entries yet.", 0
    return True, f"Verified hash chain across {len(rows)} audit entries.", len(rows)


def list_recent_audit(conn: sqlite3.Connection, limit: int = 200) -> list[sqlite3.Row]:
    limit = max(1, min(int(limit), 500))
    return conn.execute(
        """
        SELECT a.*, u.display_name AS actor_name
        FROM audit_logs a
        LEFT JOIN users u ON u.id = a.actor_id
        ORDER BY a.id DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()


def list_audit_for_entity(
    conn: sqlite3.Connection, entity_type: str, entity_id: str
) -> list[sqlite3.Row]:
    return conn.execute(
        """
        SELECT a.*, u.display_name AS actor_name
        FROM audit_logs a
        LEFT JOIN users u ON u.id = a.actor_id
        WHERE a.entity_type = ? AND a.entity_id = ?
        ORDER BY a.id ASC
        """,
        (entity_type, entity_id),
    ).fetchall()
