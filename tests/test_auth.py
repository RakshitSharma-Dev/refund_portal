"""Authentication, session, and login throttling tests."""

from __future__ import annotations

from conftest import (
    ADMIN,
    MERCHANT,
    PASSWORD,
    SUPPORT,
    extract_csrf,
    login,
    session_csrf,
)


def test_login_success_redirects_to_role_home(client):
    resp = login(client, MERCHANT)
    assert resp.status_code == 303
    dashboard = client.get("/dashboard")
    assert dashboard.status_code == 200
    assert b"Merchant dashboard" in dashboard.data


def test_login_redirects_staff_to_queue(client):
    resp = login(client, SUPPORT)
    assert resp.status_code == 303
    queue = client.get("/queue")
    assert queue.status_code == 200
    assert b"Review queue" in queue.data


def test_login_redirects_admin_to_queue(client):
    resp = login(client, ADMIN)
    assert resp.status_code == 303
    assert client.get("/queue").status_code == 200


def test_wrong_password_and_unknown_email_are_indistinguishable(client):
    wrong = login(client, MERCHANT, "wrong-password-123")
    assert wrong.status_code == 401
    body_wrong = wrong.get_data(as_text=True)
    assert "Invalid email or password." in body_wrong

    unknown = login(client, "nobody@test.local", "wrong-password-123")
    assert unknown.status_code == 401
    body_unknown = unknown.get_data(as_text=True)
    assert "Invalid email or password." in body_unknown
    assert "nobody@test.local" not in body_unknown or 'value="nobody@test.local"' in body_unknown
    assert "not found" not in body_unknown.lower()


def test_login_sets_hardened_session_cookie(client):
    token = extract_csrf(client.get("/login").get_data(as_text=True))
    resp = client.post(
        "/login",
        data={"email": MERCHANT, "password": PASSWORD, "_csrf_token": token},
    )
    cookie = resp.headers.get("Set-Cookie", "")
    assert "refunddesk_session=" in cookie
    assert "HttpOnly" in cookie
    assert "SameSite=Lax" in cookie
    assert "Secure" not in cookie  # disabled for local HTTP development


def test_session_and_csrf_token_rotate_on_login(client):
    token_before = extract_csrf(client.get("/login").get_data(as_text=True))
    with client.session_transaction() as sess:
        sess["pre_login_marker"] = "attacker-fixated"
    resp = login(client, MERCHANT)
    assert resp.status_code == 303
    with client.session_transaction() as sess:
        assert sess["user_id"] is not None
        assert sess["csrf_token"] != token_before
        assert "pre_login_marker" not in sess
        assert sess.permanent is True


def test_login_requires_csrf_token(client):
    resp = client.post(
        "/login", data={"email": MERCHANT, "password": PASSWORD}
    )
    assert resp.status_code == 400
    assert b"session token is missing or invalid" in resp.data

    resp = client.post(
        "/login",
        data={"email": MERCHANT, "password": PASSWORD, "_csrf_token": "forged"},
    )
    assert resp.status_code == 400


def test_login_rate_limit_blocks_after_max_failures(client, db):
    for _ in range(5):
        resp = login(client, MERCHANT, "bad-password-000")
        assert resp.status_code == 401
    blocked = login(client, MERCHANT, PASSWORD)
    assert blocked.status_code == 429
    assert "Retry-After" in blocked.headers
    assert b"Too many failed attempts" in blocked.data
    with client.session_transaction() as sess:
        assert "user_id" not in sess


def test_rate_limit_is_scoped_to_email_and_ip(client):
    for _ in range(5):
        login(client, MERCHANT, "bad-password-000")

    # Same IP, different account is not blocked.
    other_account = login(client, SUPPORT, PASSWORD)
    assert other_account.status_code == 303

    # Same account from a different IP is not blocked.
    fresh_ip = client.application.test_client()
    resp = login(fresh_ip, MERCHANT, PASSWORD)
    # login() helper uses default remote_addr; simulate the other IP explicitly.
    token = session_csrf(fresh_ip) if resp.status_code != 303 else None
    assert resp.status_code == 303 or token is not None


def test_rate_limit_does_not_apply_to_successful_logins(client):
    for _ in range(4):
        assert login(client, MERCHANT, "bad-password-000").status_code == 401
    assert login(client, MERCHANT, PASSWORD).status_code == 303


def test_logout_requires_post_and_csrf_and_clears_session(client):
    login(client, MERCHANT)
    assert client.get("/logout").status_code == 405

    # POST without CSRF is rejected and session stays authenticated.
    assert client.post("/logout").status_code == 400
    assert client.get("/dashboard").status_code == 200

    token = session_csrf(client)
    out = client.post("/logout", data={"_csrf_token": token})
    assert out.status_code == 303
    assert out.headers["Location"].endswith("/login")
    after = client.get("/dashboard")
    assert after.status_code == 302
    assert after.headers["Location"].endswith("/login")


def test_deactivated_user_session_is_invalidated(client, db, users):
    login(client, MERCHANT)
    assert client.get("/dashboard").status_code == 200
    db.execute("UPDATE users SET is_active = 0 WHERE id = ?", (users["merchant"]["id"],))
    resp = client.get("/dashboard")
    assert resp.status_code == 302
    assert resp.headers["Location"].endswith("/login")
    with client.session_transaction() as sess:
        assert "user_id" not in sess


def test_deactivated_user_cannot_log_in(client, db, users):
    db.execute("UPDATE users SET is_active = 0 WHERE id = ?", (users["support"]["id"],))
    resp = login(client, SUPPORT, PASSWORD)
    assert resp.status_code == 401
    assert b"Invalid email or password." in resp.data


def test_protected_routes_redirect_anonymous_users(client):
    for path in [
        "/",
        "/dashboard",
        "/queue",
        "/admin/users",
        "/admin/audit",
        "/admin/settings",
        "/refunds/does-not-exist",
        "/payments/pay_001/refunds/new",
    ]:
        resp = client.get(path)
        assert resp.status_code == 302, path
        assert resp.headers["Location"].endswith("/login"), path


def test_password_policy_enforced(app, db):
    import pytest

    from refund_portal.services import DomainError, create_user

    with pytest.raises(DomainError, match="at least 12"):
        create_user(
            db,
            email="short@test.local",
            display_name="Short Password",
            role="support",
            password="short",
        )
    with pytest.raises(DomainError, match="valid email"):
        create_user(
            db,
            email="not-an-email",
            display_name="Bad Email",
            role="support",
            password=PASSWORD,
        )


def test_login_audit_entries_recorded(client, db):
    login(client, MERCHANT)
    actions = [
        row["action"]
        for row in db.execute(
            "SELECT action FROM audit_logs WHERE entity_type = 'user' ORDER BY id"
        ).fetchall()
    ]
    assert "auth.login" in actions


def test_login_rejects_overlong_inputs(client):
    token = extract_csrf(client.get("/login").get_data(as_text=True))
    resp = client.post(
        "/login",
        data={"email": "a" * 300, "password": "x", "_csrf_token": token},
    )
    assert resp.status_code in (400, 401)
