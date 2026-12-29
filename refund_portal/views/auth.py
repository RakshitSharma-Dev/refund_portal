from __future__ import annotations

import secrets

from flask import (
    Blueprint,
    current_app,
    g,
    make_response,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from ..audit import append_audit
from ..db import get_db, write_transaction
from ..security import login_required
from ..services import (
    authenticate_user,
    login_rate_limited,
    record_login_attempt,
)

bp = Blueprint("auth", __name__)


def _render_login(error: str | None, email: str, status: int = 200):
    return render_template("auth/login.html", error=error, email=email), status


@bp.route("/login", methods=["GET", "POST"])
def login():
    if g.get("user") is not None:
        return redirect(url_for("home.index"))
    if request.method == "GET":
        return _render_login(None, "")

    email = (request.form.get("email") or "").strip()
    password = request.form.get("password") or ""
    if not email or not password:
        return _render_login("Email and password are required.", email, 400)
    if len(email) > 254 or len(password) > 256:
        return _render_login("Invalid email or password.", email, 401)

    conn = get_db()
    ip_address = request.remote_addr or "unknown"
    if login_rate_limited(
        conn,
        email,
        ip_address,
        current_app.config["LOGIN_MAX_ATTEMPTS"],
        current_app.config["LOGIN_WINDOW_SECONDS"],
    ):
        response = make_response(
            _render_login("Too many failed attempts. Please wait and try again.", email, 429)
        )
        response.headers["Retry-After"] = str(current_app.config["LOGIN_WINDOW_SECONDS"])
        return response

    user = authenticate_user(conn, email, password)
    if user is None:
        record_login_attempt(conn, email, ip_address, success=False)
        return _render_login("Invalid email or password.", email, 401)

    record_login_attempt(conn, email, ip_address, success=True)
    with write_transaction(conn):
        append_audit(
            conn,
            actor_id=user["id"],
            actor_role=user["role"],
            action="auth.login",
            entity_type="user",
            entity_id=str(user["id"]),
            summary=f"{user['display_name']} signed in.",
        )

    # Rotate the session and CSRF token after successful authentication.
    session.clear()
    session.permanent = True
    session["user_id"] = user["id"]
    session["csrf_token"] = secrets.token_urlsafe(32)
    return redirect(url_for("home.index"), code=303)


@bp.post("/logout")
@login_required
def logout():
    user = g.user
    conn = get_db()
    with write_transaction(conn):
        append_audit(
            conn,
            actor_id=user["id"],
            actor_role=user["role"],
            action="auth.logout",
            entity_type="user",
            entity_id=str(user["id"]),
            summary=f"{user['display_name']} signed out.",
        )
    session.clear()
    return redirect(url_for("auth.login"), code=303)
