"""CLI and demo-seed tests."""

from __future__ import annotations

from pathlib import Path


def fresh_app(tmp_path):
    from refund_portal import create_app

    app = create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "cli-test-secret",
            "DATABASE": str(tmp_path / "cli.sqlite3"),
            "UPLOAD_FOLDER": str(tmp_path / "uploads"),
        }
    )
    Path(app.config["DATABASE"]).parent.mkdir(parents=True, exist_ok=True)
    app.config["TEST_DB_PATH"] = app.config["DATABASE"]
    return app


def test_cli_init_seed_and_verify(tmp_path):
    app = fresh_app(tmp_path)
    runner = app.test_cli_runner()

    result = runner.invoke(args=["init-db"])
    assert result.exit_code == 0, result.output
    assert "Initialized database" in result.output

    seeded = runner.invoke(args=["seed-demo"])
    assert seeded.exit_code == 0, seeded.output
    assert "Seeded 5 demo payments" in seeded.output
    for email in [
        "merchant@demo.local",
        "merchant2@demo.local",
        "support@demo.local",
        "admin@demo.local",
    ]:
        assert email in seeded.output

    again = runner.invoke(args=["seed-demo"])
    assert again.exit_code == 0
    assert "already has users" in again.output

    verified = runner.invoke(args=["verify-audit"])
    assert verified.exit_code == 0
    assert "OK:" in verified.output

    with app.app_context():
        from refund_portal.db import get_db

        conn = get_db()
        assert conn.execute("SELECT COUNT(*) AS n FROM users").fetchone()["n"] == 4
        assert conn.execute("SELECT COUNT(*) AS n FROM payments").fetchone()["n"] == 5
        payment = conn.execute("SELECT * FROM payments WHERE id = 'pay_demo_001'").fetchone()
        assert payment["amount_minor"] == 2500000
        assert payment["currency"] == "INR"


def test_cli_verify_audit_fails_on_tampering(tmp_path):
    app = fresh_app(tmp_path)
    runner = app.test_cli_runner()
    runner.invoke(args=["init-db"])
    runner.invoke(args=["seed-demo"])

    with app.app_context():
        from refund_portal.audit import append_audit
        from refund_portal.db import get_db, write_transaction

        conn = get_db()
        with write_transaction(conn):
            append_audit(
                conn,
                actor_id=None,
                actor_role="system",
                action="test.event",
                entity_type="test",
                entity_id="1",
                summary="original",
            )
        conn.execute("DROP TRIGGER audit_logs_no_update")
        conn.execute("UPDATE audit_logs SET summary = 'tampered' WHERE action = 'test.event'")

    result = runner.invoke(args=["verify-audit"])
    assert result.exit_code == 1
    assert "FAILED:" in result.output


def test_cli_create_user(tmp_path):
    app = fresh_app(tmp_path)
    runner = app.test_cli_runner()
    runner.invoke(args=["init-db"])
    result = runner.invoke(
        args=["create-user"],
        input="new.user@example.test\nNew User\nsupport\nStrongPassword123!\n",
    )
    assert result.exit_code == 0, result.output
    assert "Created support account new.user@example.test" in result.output

    with app.app_context():
        from refund_portal.db import get_db

        row = get_db().execute("SELECT * FROM users WHERE email = 'new.user@example.test'").fetchone()
        assert row["role"] == "support"
        assert row["password_hash"].startswith("scrypt:")


def test_seed_demo_returns_accounts_with_supplied_password(app, db):
    from refund_portal.seed import seed_demo

    result = seed_demo(db, password="SharedDemoPassword1!")
    # The main test fixture already has users, so seeding is a no-op there.
    assert result["created"] is False

    fresh = fresh_app(Path(app.config["DATABASE"]).parent / "seedcheck")
    with fresh.app_context():
        from refund_portal.db import get_db, init_db

        init_db()
        conn = get_db()
        created = seed_demo(conn, password="SharedDemoPassword1!")
        assert created["created"] is True
        assert len(created["accounts"]) == 4
        assert all(account["password"] == "SharedDemoPassword1!" for account in created["accounts"])

        client = fresh.test_client()
        from conftest import extract_csrf

        page = client.get("/login").get_data(as_text=True)
        token = extract_csrf(page)
        resp = client.post(
            "/login",
            data={
                "email": "admin@demo.local",
                "password": "SharedDemoPassword1!",
                "_csrf_token": token,
            },
        )
        assert resp.status_code == 303
        assert client.get("/queue").status_code == 200
