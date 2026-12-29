"""Shared pytest fixtures for RefundDesk."""

from __future__ import annotations

import re

import pytest

from refund_portal import create_app
from refund_portal.db import get_db, init_db
from refund_portal.seed import insert_payment
from refund_portal.services import create_user

PASSWORD = "CorrectHorseBattery1!"
MERCHANT = "merchant@test.local"
MERCHANT2 = "merchant2@test.local"
SUPPORT = "support@test.local"
SUPPORT2 = "support2@test.local"
ADMIN = "admin@test.local"
ADMIN2 = "admin2@test.local"


def extract_csrf(html: str) -> str:
    match = re.search(r'name="_csrf_token" value="([^"]+)"', html)
    assert match, "CSRF token not found in page"
    return match.group(1)


def session_csrf(client) -> str:
    with client.session_transaction() as sess:
        token = sess.get("csrf_token")
    assert token, "no CSRF token in session"
    return token


def login(client, email: str, password: str = PASSWORD):
    token = extract_csrf(client.get("/login").get_data(as_text=True))
    return client.post(
        "/login",
        data={"email": email, "password": password, "_csrf_token": token},
    )


@pytest.fixture
def app(tmp_path):
    app = create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "test-secret-key",
            "DATABASE": str(tmp_path / "test.sqlite3"),
            "UPLOAD_FOLDER": str(tmp_path / "uploads"),
            "LOGIN_MAX_ATTEMPTS": 5,
            "LOGIN_WINDOW_SECONDS": 900,
        }
    )
    app.config["TEST_DB_PATH"] = app.config["DATABASE"]

    with app.app_context():
        init_db()
        conn = get_db()
        users = {}
        for key, email, name, role in [
            ("merchant", MERCHANT, "Maya Merchant", "merchant"),
            ("merchant2", MERCHANT2, "Noah Merchant", "merchant"),
            ("support", SUPPORT, "Sam Support", "support"),
            ("support2", SUPPORT2, "Sara Support", "support"),
            ("admin", ADMIN, "Avery Admin", "admin"),
            ("admin2", ADMIN2, "Alex Admin", "admin"),
        ]:
            users[key] = create_user(
                conn, email=email, display_name=name, role=role, password=PASSWORD
            )
        insert_payment(
            conn,
            payment_id="pay_001",
            merchant_id=users["merchant"]["id"],
            amount_minor=2_500_000,
            currency="INR",
            description="Invoice INV-1042",
        )
        insert_payment(
            conn,
            payment_id="pay_002",
            merchant_id=users["merchant"]["id"],
            amount_minor=400_000,
            currency="INR",
            description="Invoice INV-1043",
        )
        insert_payment(
            conn,
            payment_id="pay_other",
            merchant_id=users["merchant2"]["id"],
            amount_minor=900_000,
            currency="INR",
            description="Other merchant invoice",
        )
        app.config["TEST_USERS"] = {k: dict(v) for k, v in users.items()}
    yield app


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def db(app):
    with app.app_context():
        yield get_db()


@pytest.fixture
def users(app):
    return app.config["TEST_USERS"]


@pytest.fixture
def as_merchant(client):
    resp = login(client, MERCHANT)
    assert resp.status_code == 303
    return client


@pytest.fixture
def as_support(client):
    resp = login(client, SUPPORT)
    assert resp.status_code == 303
    return client


@pytest.fixture
def as_admin(client):
    resp = login(client, ADMIN)
    assert resp.status_code == 303
    return client


def login_client(app, email: str, password: str = PASSWORD):
    client = app.test_client()
    resp = login(client, email, password)
    assert resp.status_code == 303, f"login failed for {email}: {resp.status_code}"
    return client


def create_refund_via_http(
    client,
    *,
    payment_id: str = "pay_001",
    amount: str = "100000",
    reason: str = "Customer returned the item",
    key: str = "idem-key-0001",
):
    token = session_csrf(client)
    return client.post(
        f"/payments/{payment_id}/refunds/new",
        data={
            "_csrf_token": token,
            "amount_minor": amount,
            "reason": reason,
            "idempotency_key": key,
        },
    )
