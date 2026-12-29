"""Role-based access control, IDOR, and workflow stage enforcement."""

from __future__ import annotations

from conftest import (
    ADMIN,
    MERCHANT,
    MERCHANT2,
    SUPPORT,
    create_refund_via_http,
    extract_csrf,
    login_client,
    session_csrf,
)


def make_refund(client, *, amount="100000", key="idem-key-0001", payment_id="pay_001"):
    resp = create_refund_via_http(
        client, payment_id=payment_id, amount=amount, key=key
    )
    assert resp.status_code == 303, resp.get_data(as_text=True)
    return resp.headers["Location"].rstrip("/").rsplit("/", 1)[-1]


def test_merchant_cannot_access_staff_or_admin_areas(app):
    merchant = login_client(app, MERCHANT)
    for path in ["/queue", "/admin/users", "/admin/audit", "/admin/settings"]:
        assert merchant.get(path).status_code == 403, path
    token = session_csrf(merchant)
    resp = merchant.post(
        "/admin/settings", data={"_csrf_token": token, "support_limit_minor": "999999999"}
    )
    assert resp.status_code == 403


def test_support_cannot_access_merchant_or_admin_areas(app):
    support = login_client(app, SUPPORT)
    for path in [
        "/dashboard",
        "/payments/pay_001/refunds/new",
        "/admin/users",
        "/admin/audit",
        "/admin/settings",
    ]:
        assert support.get(path).status_code == 403, path


def test_admin_cannot_access_merchant_areas(app):
    admin = login_client(app, ADMIN)
    for path in ["/dashboard", "/payments/pay_001/refunds/new"]:
        assert admin.get(path).status_code == 403, path
    assert admin.get("/queue").status_code == 200


def test_merchant_cannot_approve_or_reject(app, db):
    merchant = login_client(app, MERCHANT)
    refund_id = make_refund(merchant)
    token = session_csrf(merchant)
    assert (
        merchant.post(
            f"/refunds/{refund_id}/approve", data={"_csrf_token": token}
        ).status_code
        == 403
    )
    assert (
        merchant.post(
            f"/refunds/{refund_id}/reject",
            data={"_csrf_token": token, "decision_note": "self-approve"},
        ).status_code
        == 403
    )
    row = db.execute("SELECT status FROM refunds WHERE id = ?", (refund_id,)).fetchone()
    assert row["status"] == "PENDING_SUPPORT"


def test_merchant_cannot_see_or_touch_another_merchants_data(app, db):
    owner = login_client(app, MERCHANT)
    other = login_client(app, MERCHANT2)
    refund_id = make_refund(owner)

    assert other.get(f"/refunds/{refund_id}").status_code == 404
    assert other.get(f"/payments/pay_001/refunds/new").status_code == 404
    resp = create_refund_via_http(
        other, payment_id="pay_001", amount="1000", key="attacker-key-1"
    )
    assert resp.status_code == 404

    dashboard = other.get("/dashboard").get_data(as_text=True)
    assert "pay_001" not in dashboard
    assert refund_id[:10] not in dashboard
    assert "pay_other" in dashboard
    # No refund row was created for the attacker's attempt.
    assert db.execute("SELECT COUNT(*) AS n FROM refunds").fetchone()["n"] == 1


def test_unknown_refund_returns_404_for_every_role(app):
    for email in (MERCHANT, SUPPORT, ADMIN):
        client = login_client(app, email)
        assert client.get("/refunds/nonexistent-id").status_code == 404


def test_stage_separation_between_support_and_admin(app, db):
    merchant = login_client(app, MERCHANT)
    support = login_client(app, SUPPORT)
    admin = login_client(app, ADMIN)

    low_id = make_refund(merchant, amount="100000", key="low-key-0001")
    high_id = make_refund(merchant, amount="600000", key="high-key-0001")

    # Admin queue is empty while both requests await support.
    assert high_id[:10] not in admin.get("/queue").get_data(as_text=True)
    support_queue = support.get("/queue").get_data(as_text=True)
    assert low_id[:10] in support_queue and high_id[:10] in support_queue

    # Admin cannot skip the support stage.
    token = session_csrf(admin)
    admin.post(f"/refunds/{low_id}/approve", data={"_csrf_token": token})
    assert (
        db.execute("SELECT status FROM refunds WHERE id = ?", (low_id,)).fetchone()["status"]
        == "PENDING_SUPPORT"
    )

    # Support approves the high-value refund -> forwarded, not processed.
    token = session_csrf(support)
    support.post(
        f"/refunds/{high_id}/approve",
        data={"_csrf_token": token, "decision_note": "Documents verified"},
    )
    high = db.execute("SELECT * FROM refunds WHERE id = ?", (high_id,)).fetchone()
    assert high["status"] == "PENDING_ADMIN"
    assert high["processed_at"] is None
    payment = db.execute("SELECT refunded_amount_minor FROM payments WHERE id = 'pay_001'").fetchone()
    assert payment["refunded_amount_minor"] == 0

    # Queues are now separated by stage.
    support_queue = support.get("/queue").get_data(as_text=True)
    admin_queue = admin.get("/queue").get_data(as_text=True)
    assert low_id[:10] in support_queue and high_id[:10] not in support_queue
    assert high_id[:10] in admin_queue and low_id[:10] not in admin_queue

    # Support cannot act on the admin stage.
    support.post(f"/refunds/{high_id}/approve", data={"_csrf_token": token})
    support.post(
        f"/refunds/{high_id}/reject",
        data={"_csrf_token": token, "decision_note": "changed mind"},
    )
    assert (
        db.execute("SELECT status FROM refunds WHERE id = ?", (high_id,)).fetchone()["status"]
        == "PENDING_ADMIN"
    )

    # Admin completes the second approval.
    token = session_csrf(admin)
    admin.post(f"/refunds/{high_id}/approve", data={"_csrf_token": token})
    high = db.execute("SELECT * FROM refunds WHERE id = ?", (high_id,)).fetchone()
    assert high["status"] == "PROCESSED"
    payment = db.execute("SELECT refunded_amount_minor FROM payments WHERE id = 'pay_001'").fetchone()
    assert payment["refunded_amount_minor"] == 600000


def test_two_person_rule_rejects_same_approver(app, db, users):
    merchant = login_client(app, MERCHANT)
    refund_id = make_refund(merchant, amount="600000", key="two-person-key")
    support = login_client(app, SUPPORT)
    support.post(
        f"/refunds/{refund_id}/approve", data={"_csrf_token": session_csrf(support)}
    )
    # Simulate a support user who was later promoted to admin and tries to complete
    # the second approval for a step they already performed.
    db.execute("UPDATE users SET role = 'admin' WHERE id = ?", (users["support"]["id"],))
    resp = support.post(
        f"/refunds/{refund_id}/approve", data={"_csrf_token": session_csrf(support)}
    )
    assert resp.status_code == 303
    row = db.execute("SELECT status FROM refunds WHERE id = ?", (refund_id,)).fetchone()
    assert row["status"] == "PENDING_ADMIN"


def test_decision_endpoints_require_valid_csrf(app, db):
    merchant = login_client(app, MERCHANT)
    support = login_client(app, SUPPORT)
    admin = login_client(app, ADMIN)
    refund_id = make_refund(merchant, amount="100000", key="csrf-key-0001")

    assert support.post(f"/refunds/{refund_id}/approve").status_code == 400
    assert (
        support.post(
            f"/refunds/{refund_id}/approve", data={"_csrf_token": "wrong-token"}
        ).status_code
        == 400
    )
    assert (
        db.execute("SELECT status FROM refunds WHERE id = ?", (refund_id,)).fetchone()["status"]
        == "PENDING_SUPPORT"
    )

    assert (
        admin.post("/admin/settings", data={"support_limit_minor": "1"}).status_code == 400
    )
    assert (
        db.execute(
            "SELECT value FROM settings WHERE key = 'support_approval_limit_minor'"
        ).fetchone()["value"]
        == "500000"
    )


def test_validation_errors_render_form_without_creating_refund(app, db):
    merchant = login_client(app, MERCHANT)
    token = session_csrf(merchant)
    cases = [
        {"amount_minor": "0", "reason": "valid reason", "idempotency_key": "key-00000001"},
        {"amount_minor": "-5", "reason": "valid reason", "idempotency_key": "key-00000002"},
        {"amount_minor": "abc", "reason": "valid reason", "idempotency_key": "key-00000003"},
        {"amount_minor": "1000", "reason": "no", "idempotency_key": "key-00000004"},
        {"amount_minor": "1000", "reason": "valid reason", "idempotency_key": "bad key!"},
    ]
    for case in cases:
        data = {"_csrf_token": token, **case}
        resp = merchant.post("/payments/pay_001/refunds/new", data=data)
        assert resp.status_code == 400, case
        assert b"alert-error" in resp.data
    assert db.execute("SELECT COUNT(*) AS n FROM refunds").fetchone()["n"] == 0


def test_evidence_route_requires_login(app):
    resp = app.test_client().get("/refunds/anything/evidence")
    assert resp.status_code == 302
    assert resp.headers["Location"].endswith("/login")
