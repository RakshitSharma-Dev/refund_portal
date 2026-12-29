"""Evidence upload validation, storage, and download tests."""

from __future__ import annotations

import hashlib
import io
from pathlib import Path

from conftest import (
    ADMIN,
    MERCHANT,
    MERCHANT2,
    SUPPORT,
    PASSWORD,
    extract_csrf,
    login,
    login_client,
    session_csrf,
)

PDF_BYTES = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n"
PNG_BYTES = b"\x89PNG\r\n\x1a\n" + b"\x00" * 40
JPG_BYTES = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00" + b"\x00" * 40


def upload_refund(
    client,
    *,
    filename: str,
    data: bytes,
    content_type: str | None = None,
    amount: str = "100000",
    key: str = "evidence-key-0001",
):
    token = session_csrf(client)
    file_field = (io.BytesIO(data), filename) if content_type is None else (io.BytesIO(data), filename, content_type)
    return client.post(
        "/payments/pay_001/refunds/new",
        data={
            "_csrf_token": token,
            "amount_minor": amount,
            "reason": "Damaged item evidence attached",
            "idempotency_key": key,
            "evidence": file_field,
        },
        content_type="multipart/form-data",
    )


def last_refund_id(db):
    return db.execute("SELECT id FROM refunds ORDER BY created_at DESC, id DESC LIMIT 1").fetchone()["id"]


def test_valid_pdf_is_stored_with_random_name_and_hash(app, db):
    merchant = login_client(app, MERCHANT)
    resp = upload_refund(merchant, filename="receipt.pdf", data=PDF_BYTES)
    assert resp.status_code == 303
    refund_id = resp.headers["Location"].rstrip("/").rsplit("/", 1)[-1]

    row = db.execute("SELECT * FROM refund_evidence WHERE refund_id = ?", (refund_id,)).fetchone()
    assert row["original_name"] == "receipt.pdf"
    assert row["content_type"] == "application/pdf"
    assert row["size_bytes"] == len(PDF_BYTES)
    assert row["sha256"] == hashlib.sha256(PDF_BYTES).hexdigest()
    assert row["stored_name"] != "receipt.pdf"
    assert len(row["stored_name"]) == 32 + len(".pdf")
    stored = Path(app.config["UPLOAD_FOLDER"]) / row["stored_name"]
    assert stored.is_file()
    assert stored.read_bytes() == PDF_BYTES


def test_png_and_jpg_are_accepted(app, db):
    merchant = login_client(app, MERCHANT)
    assert upload_refund(merchant, filename="photo.png", data=PNG_BYTES, key="png-key-000001").status_code == 303
    assert upload_refund(merchant, filename="photo.jpg", data=JPG_BYTES, key="jpg-key-000001").status_code == 303
    types = [row["content_type"] for row in db.execute("SELECT content_type FROM refund_evidence ORDER BY content_type")]
    assert types == ["image/jpeg", "image/png"]


def test_spoofed_extension_or_magic_bytes_are_rejected(app, db):
    merchant = login_client(app, MERCHANT)
    cases = [
        ("receipt.pdf", b"<html><body>not a pdf</body></html>"),
        ("receipt.pdf", PNG_BYTES),
        ("receipt.png", PDF_BYTES),
        ("photo.jpg", PNG_BYTES),
        ("receipt.exe", PDF_BYTES),
        ("receipt.html", b"%PDF-1.4\n<script>alert(1)</script>"),
        ("receipt.pdf", b""),
        ("receipt.pdf", b"   %PDF-1.4 leading whitespace"),
    ]
    for index, (filename, data) in enumerate(cases):
        resp = upload_refund(
            merchant, filename=filename, data=data, key=f"spoof-key-{index:04d}"
        )
        assert resp.status_code == 400, (filename, data[:20])
        assert b"alert-error" in resp.data
    assert db.execute("SELECT COUNT(*) AS n FROM refunds").fetchone()["n"] == 0
    upload_dir = Path(app.config["UPLOAD_FOLDER"])
    assert not any(upload_dir.iterdir())


def test_declared_content_type_must_match_contents(app, db):
    merchant = login_client(app, MERCHANT)
    resp = upload_refund(
        merchant,
        filename="photo.png",
        data=PNG_BYTES,
        content_type="text/html",
        key="mime-key-000001",
    )
    assert resp.status_code == 400
    assert b"content type does not match" in resp.data
    assert db.execute("SELECT COUNT(*) AS n FROM refunds").fetchone()["n"] == 0

    # Generic octet-stream is tolerated because bytes are sniffed independently.
    ok = upload_refund(
        merchant,
        filename="photo.png",
        data=PNG_BYTES,
        content_type="application/octet-stream",
        key="mime-key-000002",
    )
    assert ok.status_code == 303


def test_size_limit_is_enforced(app, db):
    merchant = login_client(app, MERCHANT)
    oversized = b"%PDF-1.4\n" + b"0" * (2 * 1024 * 1024)
    resp = upload_refund(merchant, filename="big.pdf", data=oversized, key="size-key-000001")
    assert resp.status_code == 400
    assert b"exceeds the 2 MB size limit" in resp.data
    assert db.execute("SELECT COUNT(*) AS n FROM refunds").fetchone()["n"] == 0

    exact = b"%PDF-1.4\n" + b"0" * (2 * 1024 * 1024 - 9)
    assert len(exact) == 2 * 1024 * 1024
    ok = upload_refund(merchant, filename="exact.pdf", data=exact, key="size-key-000002")
    assert ok.status_code == 303


def test_request_body_over_global_limit_returns_413_page(app):
    merchant = login_client(app, MERCHANT)
    huge = b"%PDF-1.4\n" + b"0" * (3 * 1024 * 1024)
    resp = upload_refund(merchant, filename="huge.pdf", data=huge, key="huge-key-000001")
    assert resp.status_code == 413
    assert b"Upload too large" in resp.data
    assert resp.headers["Content-Security-Policy"].startswith("default-src 'self'")


def test_traversal_filename_is_sanitized_and_contained(app, db):
    merchant = login_client(app, MERCHANT)
    resp = upload_refund(
        merchant,
        filename="../../evil.pdf",
        data=PDF_BYTES,
        content_type="application/pdf",
        key="traversal-key-01",
    )
    assert resp.status_code == 303
    row = db.execute("SELECT * FROM refund_evidence").fetchone()
    assert row["original_name"] == "evil.pdf"
    assert "/" not in row["stored_name"] and "\\" not in row["stored_name"]
    assert ".." not in row["stored_name"]
    upload_dir = Path(app.config["UPLOAD_FOLDER"]).resolve()
    stored = (upload_dir / row["stored_name"]).resolve()
    assert stored.parent == upload_dir
    assert stored.is_file()
    assert not (upload_dir.parent / "evil.pdf").exists()


def test_evidence_download_headers_and_ownership(app, db):
    merchant = login_client(app, MERCHANT)
    resp = upload_refund(merchant, filename="receipt.pdf", data=PDF_BYTES, key="download-key-001")
    refund_id = resp.headers["Location"].rstrip("/").rsplit("/", 1)[-1]

    download = merchant.get(f"/refunds/{refund_id}/evidence")
    assert download.status_code == 200
    assert download.data == PDF_BYTES
    disposition = download.headers["Content-Disposition"]
    assert disposition.startswith("attachment")
    assert "receipt.pdf" in disposition
    assert download.headers["Content-Type"].startswith("application/pdf")
    assert download.headers["X-Content-Type-Options"] == "nosniff"
    assert download.headers["Content-Security-Policy"] == "sandbox"
    assert "no-store" in download.headers["Cache-Control"]

    # Another merchant gets 404 (existence is not disclosed).
    other = login_client(app, MERCHANT2)
    assert other.get(f"/refunds/{refund_id}/evidence").status_code == 404
    assert other.get(f"/refunds/{refund_id}").status_code == 404

    # Staff with a legitimate review need can download it.
    support = login_client(app, SUPPORT)
    admin = login_client(app, ADMIN)
    assert support.get(f"/refunds/{refund_id}/evidence").status_code == 200
    assert admin.get(f"/refunds/{refund_id}/evidence").status_code == 200


def test_refund_without_evidence_returns_404_on_evidence_route(app):
    merchant = login_client(app, MERCHANT)
    token = session_csrf(merchant)
    resp = merchant.post(
        "/payments/pay_001/refunds/new",
        data={
            "_csrf_token": token,
            "amount_minor": "1000",
            "reason": "No evidence attached",
            "idempotency_key": "no-evidence-key1",
        },
    )
    assert resp.status_code == 303
    refund_id = resp.headers["Location"].rstrip("/").rsplit("/", 1)[-1]
    assert merchant.get(f"/refunds/{refund_id}/evidence").status_code == 404


def test_uploaded_files_are_not_publicly_routed(app, db):
    merchant = login_client(app, MERCHANT)
    upload_refund(merchant, filename="receipt.pdf", data=PDF_BYTES, key="private-key-0001")
    stored_name = db.execute("SELECT stored_name FROM refund_evidence").fetchone()["stored_name"]
    anon = app.test_client()
    for path in [
        f"/uploads/{stored_name}",
        f"/static/{stored_name}",
        f"/static/../uploads/{stored_name}",
    ]:
        assert anon.get(path).status_code in (404, 302), path


def test_idempotent_replay_does_not_duplicate_evidence(app, db):
    merchant = login_client(app, MERCHANT)
    first = upload_refund(merchant, filename="receipt.pdf", data=PDF_BYTES, key="evidence-replay-1")
    assert first.status_code == 303
    replay = upload_refund(merchant, filename="other.pdf", data=PDF_BYTES, key="evidence-replay-1")
    assert replay.status_code == 303
    assert replay.headers["Location"] == first.headers["Location"]
    assert db.execute("SELECT COUNT(*) AS n FROM refund_evidence").fetchone()["n"] == 1
    assert db.execute("SELECT COUNT(*) AS n FROM refunds").fetchone()["n"] == 1
