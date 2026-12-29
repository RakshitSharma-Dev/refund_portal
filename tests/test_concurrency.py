"""Concurrency tests using separate SQLite connections and threads."""

from __future__ import annotations

import threading

from conftest import ADMIN, MERCHANT, PASSWORD, SUPPORT

from refund_portal.audit import verify_audit_chain
from refund_portal.db import connect_database
from refund_portal.services import (
    ConflictError,
    DomainError,
    approve_refund,
    create_refund,
)


def run_concurrently(db_path, user_id, count, worker):
    barrier = threading.Barrier(count)
    results = [None] * count
    unexpected = []

    def target(index):
        conn = connect_database(db_path)
        try:
            actor = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            barrier.wait(timeout=10)
            try:
                results[index] = ("ok", worker(index, conn, actor))
            except (DomainError, ConflictError) as exc:
                conn.execute("ROLLBACK") if conn.in_transaction else None
                results[index] = ("domain_error", str(exc))
        except BaseException as exc:  # pragma: no cover - surfaced through assertion
            unexpected.append(exc)
        finally:
            conn.close()

    threads = [threading.Thread(target=target, args=(i,)) for i in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert not any(thread.is_alive() for thread in threads), "worker thread hung"
    assert not unexpected, unexpected
    return results


def test_parallel_refund_creation_never_over_allocates(app, users):
    db_path = app.config["TEST_DB_PATH"]
    # pay_002 has 400000 minor units available; eight 100000 requests race.
    results = run_concurrently(
        db_path,
        users["merchant"]["id"],
        8,
        lambda i, conn, actor: create_refund(
            conn,
            actor=actor,
            payment_id="pay_002",
            amount_minor=100000,
            reason="Concurrent refund request",
            idempotency_key=f"race-key-{i:04d}",
            upload_dir=app.config["UPLOAD_FOLDER"],
        )[1],
    )
    outcomes = [status for status, _ in results]
    assert outcomes.count("ok") == 4, results
    assert outcomes.count("domain_error") == 4, results
    assert sum(1 for status, value in results if status == "ok" and value is True) == 4

    conn = connect_database(db_path)
    try:
        count = conn.execute(
            "SELECT COUNT(*) AS n, COALESCE(SUM(amount_minor), 0) AS total FROM refunds WHERE payment_id = 'pay_002'"
        ).fetchone()
        assert count["n"] == 4
        assert count["total"] == 400000
        pending = conn.execute(
            "SELECT COALESCE(SUM(amount_minor), 0) AS total FROM refunds WHERE payment_id = 'pay_002' AND status = 'PENDING_SUPPORT'"
        ).fetchone()["total"]
        assert pending == 400000
        ok, message, _ = verify_audit_chain(conn)
        assert ok, message
    finally:
        conn.close()


def test_parallel_approval_processes_refund_exactly_once(app, users):
    db_path = app.config["TEST_DB_PATH"]
    conn = connect_database(db_path)
    try:
        actor = conn.execute("SELECT * FROM users WHERE id = ?", (users["merchant"]["id"],)).fetchone()
        refund, created = create_refund(
            conn,
            actor=actor,
            payment_id="pay_001",
            amount_minor=120000,
            reason="Concurrent approval target",
            idempotency_key="approve-race-key-1",
            upload_dir=app.config["UPLOAD_FOLDER"],
        )
        assert created
        refund_id = refund["id"]
    finally:
        conn.close()

    def approve(_i, worker_conn, actor):
        detail, message = approve_refund(worker_conn, actor=actor, refund_id=refund_id)
        return detail["status"]

    results = run_concurrently(db_path, users["support"]["id"], 6, approve)
    outcomes = [status for status, _ in results]
    assert outcomes.count("ok") == 1, results
    assert outcomes.count("domain_error") == 5, results

    conn = connect_database(db_path)
    try:
        payment = conn.execute("SELECT refunded_amount_minor FROM payments WHERE id = 'pay_001'").fetchone()
        assert payment["refunded_amount_minor"] == 120000
        refund = conn.execute("SELECT * FROM refunds WHERE id = ?", (refund_id,)).fetchone()
        assert refund["status"] == "PROCESSED"
        approved_logs = conn.execute(
            "SELECT COUNT(*) AS n FROM audit_logs WHERE action = 'refund.approved' AND entity_id = ?",
            (refund_id,),
        ).fetchone()["n"]
        assert approved_logs == 1
        ok, message, _ = verify_audit_chain(conn)
        assert ok, message
    finally:
        conn.close()


def test_parallel_idempotent_create_returns_one_refund(app, users):
    db_path = app.config["TEST_DB_PATH"]

    def create(_i, conn, actor):
        detail, created = create_refund(
            conn,
            actor=actor,
            payment_id="pay_001",
            amount_minor=50000,
            reason="Idempotent concurrent request",
            idempotency_key="same-key-for-all-threads",
            upload_dir=app.config["UPLOAD_FOLDER"],
        )
        return detail["id"], created

    results = run_concurrently(db_path, users["merchant"]["id"], 6, create)
    assert all(status == "ok" for status, _ in results), results
    values = [value for _, value in results]
    refund_ids = {refund_id for refund_id, _created in values}
    assert len(refund_ids) == 1
    assert sum(1 for _refund_id, created in values if created) == 1

    conn = connect_database(db_path)
    try:
        assert conn.execute("SELECT COUNT(*) AS n FROM refunds").fetchone()["n"] == 1
        row = conn.execute("SELECT COUNT(*) AS n FROM audit_logs WHERE action = 'refund.created'").fetchone()
        assert row["n"] == 1
    finally:
        conn.close()


def test_parallel_conflicting_idempotency_key_has_one_winner(app, users):
    db_path = app.config["TEST_DB_PATH"]

    def create(i, conn, actor):
        detail, created = create_refund(
            conn,
            actor=actor,
            payment_id="pay_001",
            amount_minor=10000 + i,
            reason="Conflicting concurrent request",
            idempotency_key="conflict-shared-key",
            upload_dir=app.config["UPLOAD_FOLDER"],
        )
        return created

    results = run_concurrently(db_path, users["merchant"]["id"], 5, create)
    outcomes = [status for status, _ in results]
    assert outcomes.count("ok") == 1, results
    assert outcomes.count("domain_error") == 4, results

    conn = connect_database(db_path)
    try:
        assert conn.execute("SELECT COUNT(*) AS n FROM refunds").fetchone()["n"] == 1
    finally:
        conn.close()


def test_parallel_admin_second_approvals_process_once(app, users):
    db_path = app.config["TEST_DB_PATH"]
    conn = connect_database(db_path)
    try:
        merchant = conn.execute("SELECT * FROM users WHERE id = ?", (users["merchant"]["id"],)).fetchone()
        support = conn.execute("SELECT * FROM users WHERE id = ?", (users["support"]["id"],)).fetchone()
        refund, _ = create_refund(
            conn,
            actor=merchant,
            payment_id="pay_001",
            amount_minor=600000,
            reason="High value concurrent approval",
            idempotency_key="admin-race-key-01",
            upload_dir=app.config["UPLOAD_FOLDER"],
        )
        approve_refund(conn, actor=support, refund_id=refund["id"])
        refund_id = refund["id"]
    finally:
        conn.close()

    def approve(_i, worker_conn, actor):
        detail, _message = approve_refund(worker_conn, actor=actor, refund_id=refund_id)
        return detail["status"]

    results = run_concurrently(db_path, users["admin"]["id"], 4, approve)
    outcomes = [status for status, _ in results]
    assert outcomes.count("ok") == 1, results
    assert outcomes.count("domain_error") == 3, results

    conn = connect_database(db_path)
    try:
        payment = conn.execute("SELECT refunded_amount_minor FROM payments WHERE id = 'pay_001'").fetchone()
        assert payment["refunded_amount_minor"] == 600000
        assert conn.execute(
            "SELECT status FROM refunds WHERE id = ?", (refund_id,)
        ).fetchone()["status"] == "PROCESSED"
        assert conn.execute(
            "SELECT COUNT(*) AS n FROM audit_logs WHERE action = 'refund.approved' AND entity_id = ?",
            (refund_id,),
        ).fetchone()["n"] == 1
        ok, message, _ = verify_audit_chain(conn)
        assert ok, message
    finally:
        conn.close()
