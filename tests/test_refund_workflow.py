"""Refund workflow: limits, approval stages, idempotency, and caps."""

from __future__ import annotations

import pytest

from conftest import (
    ADMIN,
    MERCHANT,
    MERCHANT2,
    PASSWORD,
    SUPPORT,
    create_refund_via_http,
    login_client,
    session_csrf,
)


def make_refund(client, *, amount="100000", key="idem-key-0001", payment_id="pay_001", reason="Customer returned the item"):
    resp = create_refund_via_http(
        client, payment_id=payment_id, amount=amount, key=key, reason=reason
    )
    assert resp.status_code == 303, resp.get_data(as_text=True)
    return resp.headers["Location"].rstrip("/").rsplit("/", 1)[-1]


def refund_row(db, refund_id):
    return db.execute("SELECT * FROM refunds WHERE id = ?", (refund_id,)).fetchone()


def payment_row(db, payment_id="pay_001"):
    return db.execute("SELECT * FROM payments WHERE id = ?", (payment_id,)).fetchone()


def test_support_processes_refund_within_limit(app, db):
    merchant = login_client(app, MERCHANT)
    support = login_client(app, SUPPORT)
    refund_id = make_refund(merchant, amount="500000", key="within-limit-key")

    resp = support.post(
        f"/refunds/{refund_id}/approve",
        data={"_csrf_token": session_csrf(support), "decision_note": "Receipt verified"},
    )
    assert resp.status_code == 303

    row = refund_row(db, refund_id)
    assert row["status"] == "PROCESSED"
    assert row["processed_at"] is not None
    assert row["first_approver_id"] is not None
    assert row["second_approver_id"] is None
    assert row["decision_note"] == "Receipt verified"
    assert payment_row(db)["refunded_amount_minor"] == 500000


def test_amount_one_above_limit_requires_admin_second_approval(app, db):
    merchant = login_client(app, MERCHANT)
    support = login_client(app, SUPPORT)
    admin = login_client(app, ADMIN)
    refund_id = make_refund(merchant, amount="500001", key="above-limit-key")

    support.post(
        f"/refunds/{refund_id}/approve", data={"_csrf_token": session_csrf(support)}
    )
    row = refund_row(db, refund_id)
    assert row["status"] == "PENDING_ADMIN"
    assert row["processed_at"] is None
    assert payment_row(db)["refunded_amount_minor"] == 0

    admin.post(
        f"/refunds/{refund_id}/approve",
        data={"_csrf_token": session_csrf(admin), "decision_note": "Second check done"},
    )
    row = refund_row(db, refund_id)
    assert row["status"] == "PROCESSED"
    assert row["first_approver_id"] != row["second_approver_id"]
    assert row["second_approver_id"] is not None
    assert payment_row(db)["refunded_amount_minor"] == 500001


def test_support_rejection_does_not_move_money(app, db):
    merchant = login_client(app, MERCHANT)
    support = login_client(app, SUPPORT)
    refund_id = make_refund(merchant, amount="200000", key="reject-support-key")

    support.post(
        f"/refunds/{refund_id}/reject",
        data={"_csrf_token": session_csrf(support), "decision_note": "No proof of purchase"},
    )
    row = refund_row(db, refund_id)
    assert row["status"] == "REJECTED"
    assert row["rejected_at"] is not None
    assert row["decision_note"] == "No proof of purchase"
    assert row["second_approver_id"] is None
    assert payment_row(db)["refunded_amount_minor"] == 0


def test_admin_rejection_at_second_stage(app, db):
    merchant = login_client(app, MERCHANT)
    support = login_client(app, SUPPORT)
    admin = login_client(app, ADMIN)
    refund_id = make_refund(merchant, amount="600000", key="reject-admin-key")

    support.post(
        f"/refunds/{refund_id}/approve", data={"_csrf_token": session_csrf(support)}
    )
    admin.post(
        f"/refunds/{refund_id}/reject",
        data={"_csrf_token": session_csrf(admin), "decision_note": "Policy exception"},
    )
    row = refund_row(db, refund_id)
    assert row["status"] == "REJECTED"
    assert row["first_approver_id"] is not None
    assert row["second_approver_id"] is not None
    assert row["first_approver_id"] != row["second_approver_id"]
    assert payment_row(db)["refunded_amount_minor"] == 0


def test_reject_stage_enforcement(app, db):
    merchant = login_client(app, MERCHANT)
    support = login_client(app, SUPPORT)
    admin = login_client(app, ADMIN)

    pending_support = make_refund(merchant, amount="100000", key="stage-reject-1")
    admin.post(
        f"/refunds/{pending_support}/reject",
        data={"_csrf_token": session_csrf(admin), "decision_note": "skip"},
    )
    assert refund_row(db, pending_support)["status"] == "PENDING_SUPPORT"

    pending_admin = make_refund(merchant, amount="600000", key="stage-reject-2")
    support.post(
        f"/refunds/{pending_admin}/approve", data={"_csrf_token": session_csrf(support)}
    )
    support.post(
        f"/refunds/{pending_admin}/reject",
        data={"_csrf_token": session_csrf(support), "decision_note": "too late"},
    )
    assert refund_row(db, pending_admin)["status"] == "PENDING_ADMIN"


def test_pending_refunds_reserve_available_amount(app, db):
    merchant = login_client(app, MERCHANT)
    # pay_002 is 400000 minor units.
    first = make_refund(merchant, payment_id="pay_002", amount="300000", key="cap-key-0001")
    assert refund_row(db, first)["status"] == "PENDING_SUPPORT"

    too_much = create_refund_via_http(
        merchant, payment_id="pay_002", amount="100001", key="cap-key-0002"
    )
    assert too_much.status_code == 400
    assert b"exceeds the remaining refundable amount" in too_much.data
    assert b"INR 1,000.00" in too_much.data  # remaining 100000 minor units formatted

    exact = create_refund_via_http(
        merchant, payment_id="pay_002", amount="100000", key="cap-key-0003"
    )
    assert exact.status_code == 303
    blocked = create_refund_via_http(
        merchant, payment_id="pay_002", amount="1", key="cap-key-0004"
    )
    assert blocked.status_code == 400
    assert db.execute(
        "SELECT COUNT(*) AS n FROM refunds WHERE payment_id = 'pay_002'"
    ).fetchone()["n"] == 2


def test_rejected_refund_releases_reserved_amount(app, db):
    merchant = login_client(app, MERCHANT)
    support = login_client(app, SUPPORT)
    first = make_refund(merchant, payment_id="pay_002", amount="400000", key="release-key-1")
    support.post(
        f"/refunds/{first}/reject",
        data={"_csrf_token": session_csrf(support), "decision_note": "duplicate"},
    )
    second = create_refund_via_http(
        merchant, payment_id="pay_002", amount="400000", key="release-key-2"
    )
    assert second.status_code == 303


def test_processed_refund_reduces_refundable_balance(app, db):
    merchant = login_client(app, MERCHANT)
    support = login_client(app, SUPPORT)
    first = make_refund(merchant, payment_id="pay_002", amount="400000", key="full-key-0001")
    support.post(
        f"/refunds/{first}/approve", data={"_csrf_token": session_csrf(support)}
    )
    assert payment_row(db, "pay_002")["refunded_amount_minor"] == 400000
    resp = create_refund_via_http(
        merchant, payment_id="pay_002", amount="1", key="full-key-0002"
    )
    assert resp.status_code == 400
    assert b"INR 0.00" in resp.data


def test_idempotent_replay_returns_existing_refund(app, db):
    merchant = login_client(app, MERCHANT)
    first = create_refund_via_http(
        merchant, payment_id="pay_001", amount="100000", key="replay-key-0001"
    )
    assert first.status_code == 303
    location = first.headers["Location"]

    replay = create_refund_via_http(
        merchant, payment_id="pay_001", amount="100000", key="replay-key-0001"
    )
    assert replay.status_code == 303
    assert replay.headers["Location"] == location
    assert db.execute("SELECT COUNT(*) AS n FROM refunds").fetchone()["n"] == 1


def test_idempotency_conflict_on_different_payload(app, db):
    merchant = login_client(app, MERCHANT)
    make_refund(merchant, payment_id="pay_001", amount="100000", key="conflict-key-1")

    for kwargs in [
        {"payment_id": "pay_001", "amount": "100001", "key": "conflict-key-1"},
        {"payment_id": "pay_002", "amount": "100000", "key": "conflict-key-1"},
        {"payment_id": "pay_001", "amount": "100000", "key": "conflict-key-1", "reason": "Different reason entirely"},
    ]:
        resp = create_refund_via_http(merchant, **kwargs)
        assert resp.status_code == 409, kwargs
        assert b"already used for a different refund request" in resp.data
    assert db.execute("SELECT COUNT(*) AS n FROM refunds").fetchone()["n"] == 1


def test_idempotency_key_is_scoped_per_merchant(app, db):
    merchant = login_client(app, MERCHANT)
    merchant2 = login_client(app, MERCHANT2)
    make_refund(merchant, payment_id="pay_001", amount="100000", key="shared-key-0001")
    resp = create_refund_via_http(
        merchant2, payment_id="pay_other", amount="100000", key="shared-key-0001"
    )
    assert resp.status_code == 303
    assert db.execute("SELECT COUNT(*) AS n FROM refunds").fetchone()["n"] == 2


def test_admin_updates_support_limit(app, db):
    merchant = login_client(app, MERCHANT)
    support = login_client(app, SUPPORT)
    admin = login_client(app, ADMIN)

    resp = admin.post(
        "/admin/settings",
        data={"_csrf_token": session_csrf(admin), "support_limit_minor": "100000"},
    )
    assert resp.status_code == 303
    assert (
        db.execute(
            "SELECT value FROM settings WHERE key = 'support_approval_limit_minor'"
        ).fetchone()["value"]
        == "100000"
    )
    assert (
        db.execute(
            "SELECT action, metadata FROM audit_logs WHERE action = 'settings.limit_updated'"
        ).fetchone()["action"]
        == "settings.limit_updated"
    )

    at_limit = make_refund(merchant, amount="100000", key="new-limit-at")
    above_limit = make_refund(merchant, amount="100001", key="new-limit-above")
    support.post(f"/refunds/{at_limit}/approve", data={"_csrf_token": session_csrf(support)})
    support.post(f"/refunds/{above_limit}/approve", data={"_csrf_token": session_csrf(support)})
    assert refund_row(db, at_limit)["status"] == "PROCESSED"
    assert refund_row(db, above_limit)["status"] == "PENDING_ADMIN"


def test_invalid_limit_update_is_rejected(app, db):
    admin = login_client(app, ADMIN)
    for value in ["-1", "abc", "", "1.5", "1000000000001"]:
        resp = admin.post(
            "/admin/settings",
            data={"_csrf_token": session_csrf(admin), "support_limit_minor": value},
        )
        assert resp.status_code == 200, value
        assert b"alert-error" in resp.data
    assert (
        db.execute(
            "SELECT value FROM settings WHERE key = 'support_approval_limit_minor'"
        ).fetchone()["value"]
        == "500000"
    )


def test_zero_limit_forces_admin_review(app, db):
    merchant = login_client(app, MERCHANT)
    support = login_client(app, SUPPORT)
    admin = login_client(app, ADMIN)
    admin.post(
        "/admin/settings",
        data={"_csrf_token": session_csrf(admin), "support_limit_minor": "0"},
    )
    refund_id = make_refund(merchant, amount="1", key="zero-limit-key-1")
    support.post(
        f"/refunds/{refund_id}/approve", data={"_csrf_token": session_csrf(support)}
    )
    assert refund_row(db, refund_id)["status"] == "PENDING_ADMIN"


def test_service_layer_rejects_merchant_self_approval(app, db, users):
    from refund_portal.services import ForbiddenError, approve_refund, create_refund

    merchant_row = db.execute("SELECT * FROM users WHERE id = ?", (users["merchant"]["id"],)).fetchone()
    support_row = db.execute("SELECT * FROM users WHERE id = ?", (users["support"]["id"],)).fetchone()
    detail, created = create_refund(
        db,
        actor=merchant_row,
        payment_id="pay_001",
        amount_minor=1000,
        reason="Service level test",
        idempotency_key="service-key-0001",
        upload_dir=app.config["UPLOAD_FOLDER"],
    )
    assert created is True
    with pytest.raises(ForbiddenError):
        approve_refund(db, actor=merchant_row, refund_id=detail["id"])
    with pytest.raises(ForbiddenError):
        create_refund(
            db,
            actor=support_row,
            payment_id="pay_001",
            amount_minor=1000,
            reason="Service level test",
            idempotency_key="service-key-0002",
            upload_dir=app.config["UPLOAD_FOLDER"],
        )


def test_decision_note_length_is_validated(app, db):
    merchant = login_client(app, MERCHANT)
    support = login_client(app, SUPPORT)
    refund_id = make_refund(merchant, amount="100000", key="note-length-key")
    resp = support.post(
        f"/refunds/{refund_id}/approve",
        data={"_csrf_token": session_csrf(support), "decision_note": "x" * 2001},
        follow_redirects=True,
    )
    assert resp.status_code == 200
    assert b"at most 2000 characters" in resp.data
    assert refund_row(db, refund_id)["status"] == "PENDING_SUPPORT"


def test_merchant_dashboard_shows_status_updates(app, db):
    merchant = login_client(app, MERCHANT)
    support = login_client(app, SUPPORT)
    refund_id = make_refund(merchant, amount="100000", key="dashboard-key-1")
    page = merchant.get("/dashboard").get_data(as_text=True)
    assert refund_id[:10] in page
    assert "PENDING SUPPORT" in page
    support.post(
        f"/refunds/{refund_id}/approve", data={"_csrf_token": session_csrf(support)}
    )
    page = merchant.get("/dashboard").get_data(as_text=True)
    assert "PROCESSED" in page
    detail = merchant.get(f"/refunds/{refund_id}").get_data(as_text=True)
    assert "refund.approved" in detail
