from __future__ import annotations

from pathlib import Path

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    g,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)

from ..audit import list_audit_for_entity
from ..db import get_db
from ..security import login_required, role_required
from ..services import (
    DomainError,
    approve_refund,
    get_refund,
    get_refund_detail,
    get_support_limit,
    reject_refund,
)

bp = Blueprint("refunds", __name__, url_prefix="/refunds")


def _visible_refund(refund_id: str):
    conn = get_db()
    refund = get_refund_detail(conn, refund_id)
    if refund is None:
        abort(404)
    if g.user["role"] == "merchant" and refund["merchant_id"] != g.user["id"]:
        abort(404)
    return conn, refund


@bp.get("/<refund_id>")
@login_required
def detail(refund_id: str):
    conn, refund = _visible_refund(refund_id)
    audit_logs = list_audit_for_entity(conn, "refund", refund_id)
    return render_template(
        "refunds/detail.html",
        refund=refund,
        audit_logs=audit_logs,
        limit=get_support_limit(conn),
    )


@bp.get("/<refund_id>/evidence")
@login_required
def evidence(refund_id: str):
    conn, refund = _visible_refund(refund_id)
    row = conn.execute(
        "SELECT * FROM refund_evidence WHERE refund_id = ?", (refund_id,)
    ).fetchone()
    if row is None:
        abort(404)
    upload_dir = Path(current_app.config["UPLOAD_FOLDER"]).resolve()
    path = (upload_dir / row["stored_name"]).resolve()
    if path.parent != upload_dir or not path.is_file():
        abort(404)
    response = send_file(
        path,
        mimetype=row["content_type"],
        as_attachment=True,
        download_name=row["original_name"],
        max_age=0,
    )
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Security-Policy"] = "sandbox"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


def _decision(action: str, refund_id: str):
    conn = get_db()
    try:
        if action == "approve":
            _, message = approve_refund(
                conn,
                actor=g.user,
                refund_id=refund_id,
                decision_note=request.form.get("decision_note"),
            )
        else:
            _, message = reject_refund(
                conn,
                actor=g.user,
                refund_id=refund_id,
                decision_note=request.form.get("decision_note"),
            )
    except DomainError as exc:
        if exc.status_code == 404:
            abort(404)
        if exc.status_code == 403:
            abort(403)
        flash(exc.message, "error")
    else:
        flash(message, "success")
    return redirect(url_for("refunds.detail", refund_id=refund_id), code=303)


@bp.post("/<refund_id>/approve")
@role_required("support", "admin")
def approve(refund_id: str):
    return _decision("approve", refund_id)


@bp.post("/<refund_id>/reject")
@role_required("support", "admin")
def reject(refund_id: str):
    return _decision("reject", refund_id)
