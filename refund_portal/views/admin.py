from __future__ import annotations

from flask import (
    Blueprint,
    flash,
    g,
    redirect,
    render_template,
    request,
    url_for,
)

from ..audit import list_recent_audit, verify_audit_chain
from ..db import get_db
from ..security import role_required
from ..services import DomainError, get_support_limit, update_support_limit

bp = Blueprint("admin", __name__, url_prefix="/admin")


@bp.get("/users")
@role_required("admin")
def users():
    rows = get_db().execute(
        """
        SELECT id, email, display_name, role, is_active, created_at
        FROM users
        ORDER BY role, id
        """
    ).fetchall()
    return render_template("admin/users.html", users=rows)


@bp.get("/audit")
@role_required("admin")
def audit():
    conn = get_db()
    logs = list_recent_audit(conn, 200)
    ok, message, total = verify_audit_chain(conn)
    return render_template(
        "admin/audit.html", logs=logs, chain_ok=ok, chain_message=message, total_entries=total
    )


@bp.route("/settings", methods=["GET", "POST"])
@role_required("admin")
def settings():
    conn = get_db()
    error = None
    raw_value = ""
    if request.method == "POST":
        raw_value = (request.form.get("support_limit_minor") or "").strip()
        try:
            old_limit, new_limit = update_support_limit(
                conn, actor=g.user, new_limit_minor=raw_value
            )
        except DomainError as exc:
            error = exc.message
        else:
            if old_limit == new_limit:
                flash("Approval limit unchanged.", "info")
            else:
                flash("Support approval limit updated.", "success")
            return redirect(url_for("admin.settings"), code=303)
    else:
        raw_value = str(get_support_limit(conn))
    return render_template(
        "admin/settings.html",
        limit=get_support_limit(conn),
        raw_value=raw_value,
        error=error,
    )
