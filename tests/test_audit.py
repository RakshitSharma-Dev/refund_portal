"""Append-only audit log and hash-chain integrity tests."""

from __future__ import annotations

import sqlite3

import pytest

from conftest import (
    ADMIN,
    MERCHANT,
    SUPPORT,
    create_refund_via_http,
    login_client,
    session_csrf,
)


def make_refund(client, *, amount="100000", key="audit-key-0001"):
    resp = create_refund_via_http(
        client, payment_id="pay_001", amount=amount, key=key
    )
    assert resp.status_code == 303
    return resp.headers["Location"].rstrip("/").rsplit("/", 1)[-1]


def test_empty_database_chain_is_valid(app, db):
    from refund_portal.audit import verify_audit_chain

    ok, message, total = verify_audit_chain(db)
    assert ok is True
    assert total == 0
    assert "No audit entries" in message


def test_workflow_builds_valid_hash_chain(app, db):
    from refund_portal.audit import verify_audit_chain

    merchant = login_client(app, MERCHANT)
    support = login_client(app, SUPPORT)
    admin = login_client(app, ADMIN)
    high = make_refund(merchant, amount="600000", key="audit-high-key1")
    support.post(f"/refunds/{high}/approve", data={"_csrf_token": session_csrf(support)})
    admin.post(
        f"/refunds/{high}/approve",
        data={"_csrf_token": session_csrf(admin), "decision_note": "final ok"},
    )
    admin.post(
        "/admin/settings",
        data={"_csrf_token": session_csrf(admin), "support_limit_minor": "750000"},
    )

    ok, message, total = verify_audit_chain(db)
    assert ok is True, message
    assert total >= 7
    assert "Verified hash chain" in message

    rows = db.execute("SELECT * FROM audit_logs ORDER BY id").fetchall()
    assert rows[0]["prev_hash"] == "0" * 64
    for previous, current in zip(rows, rows[1:]):
        assert current["prev_hash"] == previous["entry_hash"]
        assert len(current["entry_hash"]) == 64

    actions = [row["action"] for row in rows]
    for expected in [
        "auth.login",
        "refund.created",
        "refund.forwarded_to_admin",
        "refund.approved",
        "settings.limit_updated",
    ]:
        assert expected in actions

    created = next(row for row in rows if row["action"] == "refund.created")
    assert created["entity_id"] == high
    assert created["actor_role"] == "merchant"
    assert '"amount_minor":600000' in created["metadata"]

    forwarded = next(row for row in rows if row["action"] == "refund.forwarded_to_admin")
    assert '"limit_minor":500000' in forwarded["metadata"]

    approved = [row for row in rows if row["action"] == "refund.approved"]
    assert len(approved) == 1
    assert approved[0]["actor_role"] == "admin"


def test_audit_table_is_append_only_at_database_level(app, db):
    login_client(app, ADMIN)
    first = db.execute("SELECT * FROM audit_logs ORDER BY id LIMIT 1").fetchone()
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        db.execute("UPDATE audit_logs SET summary = 'tampered' WHERE id = ?", (first["id"],))
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        db.execute("DELETE FROM audit_logs WHERE id = ?", (first["id"],))
    assert db.execute("SELECT COUNT(*) AS n FROM audit_logs").fetchone()["n"] == 1
    assert db.execute("SELECT summary FROM audit_logs WHERE id = ?", (first["id"],)).fetchone()["summary"] == first["summary"]


def test_verify_detects_modified_entry_even_after_trigger_removed(app, db):
    from refund_portal.audit import verify_audit_chain

    merchant = login_client(app, MERCHANT)
    support = login_client(app, SUPPORT)
    make_refund(merchant, amount="100000", key="tamper-key-0001")
    support.post(
        f"/refunds/{db.execute('SELECT id FROM refunds').fetchone()['id']}/approve",
        data={"_csrf_token": session_csrf(support)},
    )
    assert verify_audit_chain(db)[0] is True

    # Simulate an attacker with direct database access who disables the trigger.
    db.execute("DROP TRIGGER audit_logs_no_update")
    target = db.execute("SELECT id, summary FROM audit_logs WHERE action = 'refund.approved'").fetchone()
    db.execute("UPDATE audit_logs SET summary = ? WHERE id = ?", (target["summary"] + " (edited)", target["id"]))

    ok, message, _total = verify_audit_chain(db)
    assert ok is False
    assert str(target["id"]) in message
    assert "Hash mismatch" in message


def test_verify_detects_deleted_entry_even_after_trigger_removed(app, db):
    from refund_portal.audit import verify_audit_chain

    merchant = login_client(app, MERCHANT)
    make_refund(merchant, amount="100000", key="delete-key-0001")
    make_refund(merchant, amount="100001", key="delete-key-0002")
    rows = db.execute("SELECT id FROM audit_logs WHERE action = 'refund.created' ORDER BY id").fetchall()
    assert len(rows) == 2

    db.execute("DROP TRIGGER audit_logs_no_delete")
    db.execute("DELETE FROM audit_logs WHERE id = ?", (rows[0]["id"],))

    ok, message, _total = verify_audit_chain(db)
    assert ok is False
    assert "Broken link" in message


def test_verify_detects_metadata_or_link_tampering(app, db):
    from refund_portal.audit import verify_audit_chain

    merchant = login_client(app, MERCHANT)
    make_refund(merchant, amount="100000", key="meta-key-00001")
    db.execute("DROP TRIGGER audit_logs_no_update")
    db.execute("UPDATE audit_logs SET metadata = '{\"amount_minor\":1}' WHERE action = 'refund.created'")
    ok, message, _ = verify_audit_chain(db)
    assert ok is False
    assert "Hash mismatch" in message


def test_append_audit_requires_transaction(app, db):
    from refund_portal.audit import append_audit

    with pytest.raises(RuntimeError, match="write transaction"):
        append_audit(
            db,
            actor_id=None,
            actor_role="system",
            action="test.event",
            entity_type="test",
            entity_id="1",
            summary="should fail",
        )
    assert db.execute("SELECT COUNT(*) AS n FROM audit_logs").fetchone()["n"] == 0


def test_admin_audit_page_reports_integrity(app, db):
    merchant = login_client(app, MERCHANT)
    support = login_client(app, SUPPORT)
    refund_id = make_refund(merchant, amount="100000", key="audit-page-key1")
    support.post(f"/refunds/{refund_id}/approve", data={"_csrf_token": session_csrf(support)})

    admin = login_client(app, ADMIN)
    page = admin.get("/admin/audit")
    assert page.status_code == 200
    text = page.get_data(as_text=True)
    assert "Integrity verified" in text
    assert "refund.created" in text
    assert "refund.approved" in text

    # Only admins can view audit data.
    assert merchant.get("/admin/audit").status_code == 403
    assert support.get("/admin/audit").status_code == 403


def test_audit_logs_do_not_store_raw_secrets(app, db):
    login_client(app, MERCHANT)
    rows = db.execute("SELECT summary, metadata FROM audit_logs").fetchall()
    joined = "\n".join(f"{row['summary']}\n{row['metadata']}" for row in rows)
    assert "CorrectHorseBattery1!" not in joined
