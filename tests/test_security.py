"""Security headers, output encoding, injection resistance, and error handling."""

from __future__ import annotations

import io
import re

from conftest import (
    ADMIN,
    MERCHANT,
    PASSWORD,
    SUPPORT,
    create_refund_via_http,
    extract_csrf,
    login,
    login_client,
    session_csrf,
)

EXPECTED_CSP = (
    "default-src 'self'; style-src 'self'; img-src 'self' data:; script-src 'none'; "
    "object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
)


def test_security_headers_on_public_and_authenticated_pages(app):
    anon = app.test_client()
    pages = [anon.get("/login")]
    pages.append(login_client(app, MERCHANT).get("/dashboard"))
    pages.append(anon.get("/does-not-exist"))
    for resp in pages:
        headers = resp.headers
        assert headers["Content-Security-Policy"] == EXPECTED_CSP
        assert headers["X-Content-Type-Options"] == "nosniff"
        assert headers["X-Frame-Options"] == "DENY"
        assert headers["Referrer-Policy"] == "no-referrer"
        assert "camera=()" in headers["Permissions-Policy"]
        assert headers["Cache-Control"] == "no-store"
        assert "Strict-Transport-Security" not in headers


def test_hsts_and_secure_cookie_can_be_enabled(app):
    app.config["ENABLE_HSTS"] = True
    app.config["SESSION_COOKIE_SECURE"] = True
    try:
        client = app.test_client()
        page = client.get("/login")
        assert page.headers["Strict-Transport-Security"] == "max-age=31536000; includeSubDomains"
        token = extract_csrf(page.get_data(as_text=True))
        resp = client.post(
            "/login",
            data={"email": MERCHANT, "password": PASSWORD, "_csrf_token": token},
        )
        cookie = resp.headers["Set-Cookie"]
        assert "Secure" in cookie and "HttpOnly" in cookie and "SameSite=Lax" in cookie
    finally:
        app.config["ENABLE_HSTS"] = False
        app.config["SESSION_COOKIE_SECURE"] = False


def test_templates_have_no_inline_scripts_or_styles(app):
    merchant = login_client(app, MERCHANT)
    support = login_client(app, SUPPORT)
    admin = login_client(app, ADMIN)
    resp = create_refund_via_http(
        merchant, payment_id="pay_001", amount="100000", key="inline-check-key1"
    )
    refund_id = resp.headers["Location"].rstrip("/").rsplit("/", 1)[-1]

    pages = [
        merchant.get("/dashboard"),
        merchant.get("/payments/pay_001/refunds/new"),
        merchant.get(f"/refunds/{refund_id}"),
        support.get("/queue"),
        support.get(f"/refunds/{refund_id}"),
        admin.get("/queue"),
        admin.get("/admin/users"),
        admin.get("/admin/audit"),
        admin.get("/admin/settings"),
        app.test_client().get("/login"),
    ]
    for page in pages:
        assert page.status_code == 200
        html = page.get_data(as_text=True)
        assert "<script" not in html.lower()
        assert not re.search(r"\son[a-z]+\s*=", html, re.I), "inline event handler found"
        assert 'style="' not in html


def test_stored_xss_in_refund_fields_is_escaped_everywhere(app, db):
    merchant = login_client(app, MERCHANT)
    support = login_client(app, SUPPORT)
    admin = login_client(app, ADMIN)
    payload = "<script>alert('xss')</script>"
    resp = create_refund_via_http(
        merchant,
        payment_id="pay_001",
        amount="100000",
        reason=f"Refund reason {payload}",
        key="xss-key-00000001",
    )
    assert resp.status_code == 303
    refund_id = resp.headers["Location"].rstrip("/").rsplit("/", 1)[-1]

    support.post(
        f"/refunds/{refund_id}/reject",
        data={"_csrf_token": session_csrf(support), "decision_note": f"note {payload}"},
    )
    admin_page = admin.get("/admin/audit")
    admin_client = login_client(app, ADMIN)
    admin_client.post(
        "/admin/settings",
        data={"_csrf_token": session_csrf(admin_client), "support_limit_minor": "600000"},
    )
    # A crafted display name is also rendered safely in the audit/actor views.
    db.execute("UPDATE users SET display_name = ? WHERE email = ?", (payload, SUPPORT))

    escaped = "&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;"
    detail_pages = [
        merchant.get(f"/refunds/{refund_id}"),
        support.get(f"/refunds/{refund_id}"),
        admin.get("/admin/users"),
        admin.get("/admin/audit"),
    ]
    for page in detail_pages:
        html = page.get_data(as_text=True)
        assert payload not in html
        assert "<script>alert" not in html
        assert escaped in html

    other_pages = [
        merchant.get("/dashboard"),
        support.get("/queue"),
        admin_page,
    ]
    for page in other_pages:
        html = page.get_data(as_text=True)
        assert payload not in html
        assert "<script>alert" not in html


def test_flash_error_messages_are_escaped(app):
    merchant = login_client(app, MERCHANT)
    token = session_csrf(merchant)
    resp = merchant.post(
        "/payments/pay_001/refunds/new",
        data={
            "_csrf_token": token,
            "amount_minor": "999999999999",
            "reason": "Valid refund reason",
            "idempotency_key": "flash-key-00001",
        },
    )
    assert resp.status_code == 400
    assert b"alert-error" in resp.data
    assert b"exceeds the remaining refundable amount" in resp.data

    payload = "<img src=x onerror=alert(1)>"
    resp = merchant.post(
        "/payments/pay_001/refunds/new",
        data={
            "_csrf_token": token,
            "amount_minor": "1000",
            "reason": "Evidence attached " + payload,
            "idempotency_key": "flash-key-00002",
        },
        follow_redirects=True,
    )
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert payload not in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html
    assert "alert(1)" in html  # present only in escaped form


def test_sql_injection_payloads_do_not_break_queries(app, db):
    anon = app.test_client()
    token = extract_csrf(anon.get("/login").get_data(as_text=True))
    for email in [
        "merchant@test.local' OR '1'='1",
        "merchant@test.local' --",
        "' OR 1=1 --",
        "merchant@test.local'; DROP TABLE users; --",
    ]:
        resp = anon.post(
            "/login",
            data={"email": email, "password": "anything-at-all", "_csrf_token": token},
        )
        assert resp.status_code == 401, email
        assert b"Invalid email or password." in resp.data

    merchant = login_client(app, MERCHANT)
    for path in [
        "/payments/pay_001'%20OR%20'1'='1/refunds/new",
        "/payments/pay_001'%20--/refunds/new",
    ]:
        assert merchant.get(path).status_code == 404, path
    for refund_id in ["'%20OR%201=1%20--", "x'%20UNION%20SELECT%201--"]:
        assert merchant.get(f"/refunds/{refund_id}").status_code == 404

    admin = login_client(app, ADMIN)
    resp = admin.post(
        "/admin/settings",
        data={"_csrf_token": session_csrf(admin), "support_limit_minor": "1; DROP TABLE users"},
    )
    assert resp.status_code == 200
    assert b"alert-error" in resp.data
    assert db.execute("SELECT COUNT(*) AS n FROM users").fetchone()["n"] == 6
    assert (
        db.execute(
            "SELECT value FROM settings WHERE key = 'support_approval_limit_minor'"
        ).fetchone()["value"]
        == "500000"
    )

    resp = create_refund_via_http(
        merchant,
        payment_id="pay_001",
        amount="1000",
        reason="Normal reason",
        key="'; DROP TABLE refunds; --",
    )
    assert resp.status_code == 400
    assert db.execute("SELECT COUNT(*) AS n FROM refunds").fetchone()["n"] == 0


def test_error_pages_are_generic_and_do_not_leak_details(app):
    anon = app.test_client()
    not_found = anon.get("/definitely/not/a/real/page")
    assert not_found.status_code == 404
    html = not_found.get_data(as_text=True)
    assert "Not found" in html
    assert "Traceback" not in html
    assert "Werkzeug" not in html
    assert "/definitely/not/a/real/page" not in html

    method = anon.get("/logout")
    assert method.status_code == 405
    assert b"Traceback" not in method.data

    merchant = login_client(app, MERCHANT)
    forbidden = merchant.get("/admin/users")
    assert forbidden.status_code == 403
    assert b"Access denied" in forbidden.data
    assert b"admin" not in forbidden.data.lower().replace(b'class="role-pill', b"")


def test_failed_login_response_does_not_echo_password(app):
    client = app.test_client()
    token = extract_csrf(client.get("/login").get_data(as_text=True))
    secret = "SuperSecretWrongPassword123!"
    resp = client.post(
        "/login",
        data={"email": MERCHANT, "password": secret, "_csrf_token": token},
    )
    assert resp.status_code == 401
    assert secret.encode() not in resp.data


def test_unsafe_methods_rejected_where_not_supported(app):
    merchant = login_client(app, MERCHANT)
    token = session_csrf(merchant)
    for path in ["/dashboard", "/queue", "/admin/users", "/admin/audit"]:
        resp = merchant.post(path, data={"_csrf_token": token})
        assert resp.status_code in (403, 405), path
    # Unsafe methods are rejected without a CSRF token, and routed to 405 with one.
    assert merchant.delete("/dashboard").status_code == 400
    headers = {"X-CSRF-Token": token}
    assert merchant.delete("/dashboard", headers=headers).status_code == 405
    assert merchant.put("/dashboard", headers=headers).status_code == 405
