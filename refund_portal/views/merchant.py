from __future__ import annotations

import uuid

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    g,
    redirect,
    render_template,
    request,
    url_for,
)

from ..db import get_db
from ..security import role_required
from ..services import (
    DomainError,
    create_refund,
    get_payment_for_merchant,
    list_payments_for_merchant,
    list_refunds_for_merchant,
)

bp = Blueprint("merchant", __name__)


@bp.get("/dashboard")
@role_required("merchant")
def dashboard():
    conn = get_db()
    payments = list_payments_for_merchant(conn, g.user["id"])
    refunds = list_refunds_for_merchant(conn, g.user["id"])
    return render_template("merchant/dashboard.html", payments=payments, refunds=refunds)


@bp.route("/payments/<payment_id>/refunds/new", methods=["GET", "POST"])
@role_required("merchant")
def new_refund(payment_id: str):
    conn = get_db()
    payment = get_payment_for_merchant(conn, payment_id, g.user["id"])
    if payment is None:
        abort(404)

    if request.method == "GET":
        form = {"amount_minor": "", "reason": "", "idempotency_key": uuid.uuid4().hex}
        return render_template("merchant/new_refund.html", payment=payment, form=form, error=None)

    form = {
        "amount_minor": (request.form.get("amount_minor") or "").strip(),
        "reason": request.form.get("reason") or "",
        "idempotency_key": (request.form.get("idempotency_key") or "").strip() or uuid.uuid4().hex,
    }
    uploaded = request.files.get("evidence")
    evidence = None
    if uploaded is not None and uploaded.filename:
        evidence = (uploaded.filename, uploaded.mimetype, uploaded.read())

    try:
        refund, was_created = create_refund(
            conn,
            actor=g.user,
            payment_id=payment_id,
            amount_minor=form["amount_minor"],
            reason=form["reason"],
            idempotency_key=form["idempotency_key"],
            evidence=evidence,
            upload_dir=current_app.config["UPLOAD_FOLDER"],
            max_evidence_bytes=current_app.config["MAX_EVIDENCE_BYTES"],
        )
    except DomainError as exc:
        if exc.status_code == 404:
            abort(404)
        return (
            render_template(
                "merchant/new_refund.html",
                payment=payment,
                form=form,
                error=exc.message,
            ),
            exc.status_code,
        )

    if was_created:
        flash("Refund request submitted for review.", "success")
    else:
        flash("This request was already submitted; showing the existing request.", "info")
    return redirect(url_for("refunds.detail", refund_id=refund["id"]), code=303)
