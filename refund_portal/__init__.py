"""RefundDesk application factory."""

from __future__ import annotations

import os
import secrets
from datetime import timedelta
from pathlib import Path

from flask import Flask, g, render_template, session
from werkzeug.exceptions import HTTPException

from . import db as db_module
from .audit import verify_audit_chain
from .security import csrf_protect, get_csrf_token
from .util import format_money, format_timestamp, short_id

DEFAULT_CSP = (
    "default-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "script-src 'none'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'; "
    "form-action 'self'"
)


def _env_flag(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
        DATABASE=os.environ.get("REFUNDDESK_DATABASE")
        or str(Path(app.instance_path) / "refunddesk.sqlite3"),
        UPLOAD_FOLDER=os.environ.get("REFUNDDESK_UPLOAD_FOLDER")
        or str(Path(app.instance_path) / "uploads"),
        MAX_CONTENT_LENGTH=3 * 1024 * 1024,
        MAX_EVIDENCE_BYTES=2 * 1024 * 1024,
        SESSION_COOKIE_NAME="refunddesk_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=_env_flag("REFUNDDESK_COOKIE_SECURE", False),
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
        LOGIN_MAX_ATTEMPTS=5,
        LOGIN_WINDOW_SECONDS=900,
        ENABLE_HSTS=_env_flag("REFUNDDESK_ENABLE_HSTS", False),
        TESTING=False,
    )

    env_db = os.environ.get("REFUNDDESK_DATABASE")
    if test_config:
        app.config.update(test_config)
    elif not env_db:
        Path(app.instance_path).mkdir(parents=True, exist_ok=True)
        app.logger.warning(
            "SECRET_KEY is not set; using an ephemeral key. Sessions reset on restart."
        )

    if not app.config.get("SECRET_KEY"):
        app.config["SECRET_KEY"] = secrets.token_hex(32)

    db_path = str(app.config["DATABASE"])
    if db_path != ":memory:" and not db_path.startswith("file:"):
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    Path(app.config["UPLOAD_FOLDER"]).mkdir(parents=True, exist_ok=True)

    db_module.init_app(app)

    from .views.admin import bp as admin_bp
    from .views.auth import bp as auth_bp
    from .views.home import bp as home_bp
    from .views.merchant import bp as merchant_bp
    from .views.refunds import bp as refunds_bp
    from .views.staff import bp as staff_bp

    app.register_blueprint(home_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(merchant_bp)
    app.register_blueprint(refunds_bp)
    app.register_blueprint(staff_bp)
    app.register_blueprint(admin_bp)

    @app.before_request
    def load_user_and_protect_csrf():
        user_id = session.get("user_id")
        if user_id is None:
            g.user = None
        else:
            row = db_module.get_db().execute(
                "SELECT * FROM users WHERE id = ? AND is_active = 1", (user_id,)
            ).fetchone()
            if row is None:
                session.clear()
                g.user = None
            else:
                g.user = row
        csrf_protect()

    @app.context_processor
    def inject_template_helpers():
        return {"csrf_token": get_csrf_token}

    app.jinja_env.filters["money"] = format_money
    app.jinja_env.filters["dt"] = format_timestamp
    app.jinja_env.filters["short_id"] = short_id

    @app.after_request
    def security_headers(response):
        response.headers.setdefault("Content-Security-Policy", DEFAULT_CSP)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
        )
        if response.mimetype in ("text/html", "application/json"):
            response.headers.setdefault("Cache-Control", "no-store")
        if app.config.get("ENABLE_HSTS"):
            response.headers.setdefault(
                "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
            )
        return response

    def _error_page(code: int, title: str, message: str, status: int):
        return render_template("error.html", code=code, title=title, message=message), status

    @app.errorhandler(400)
    def bad_request(error):
        description = getattr(error, "description", None) or (
            "The request could not be understood."
        )
        return _error_page(400, "Bad request", description, 400)

    @app.errorhandler(403)
    def forbidden(_error):
        return _error_page(
            403, "Access denied", "Your account does not have access to this resource.", 403
        )

    @app.errorhandler(404)
    def not_found(_error):
        return _error_page(
            404, "Not found", "The page or resource you requested could not be found.", 404
        )

    @app.errorhandler(413)
    def payload_too_large(_error):
        return _error_page(
            413,
            "Upload too large",
            "The uploaded request exceeds the maximum allowed size.",
            413,
        )

    @app.errorhandler(429)
    def too_many_requests(_error):
        return _error_page(
            429, "Slow down", "Too many requests. Please wait and try again.", 429
        )

    @app.errorhandler(500)
    def server_error(_error):
        return _error_page(
            500,
            "Something went wrong",
            "An unexpected error occurred. No changes were saved.",
            500,
        )

    @app.errorhandler(HTTPException)
    def http_error(error: HTTPException):
        code = error.code or 500
        if code == 400:
            return bad_request(error)
        if code == 403:
            return forbidden(error)
        if code == 404:
            return not_found(error)
        return (
            render_template(
                "error.html",
                code=code,
                title=error.name,
                message=error.description or "Request failed.",
            ),
            code,
        )

    @app.cli.command("init-db")
    def init_db_command():
        """Create database tables."""
        db_module.init_db()
        print(f"Initialized database at {app.config['DATABASE']}")

    @app.cli.command("seed-demo")
    def seed_demo_command():
        """Seed demo accounts and payments (prints generated passwords once)."""
        from .seed import seed_demo

        db_module.init_db()
        result = seed_demo(db_module.get_db())
        if not result["created"]:
            print("Database already has users; nothing seeded.")
            return
        print(f"Seeded {result['payments']} demo payments. Store these passwords now:")
        for account in result["accounts"]:
            print(f"  {account['role']:8s} {account['email']:24s} {account['password']}")

    @app.cli.command("create-user")
    def create_user_command():
        """Create a user interactively."""
        import getpass

        from .services import create_user

        db_module.init_db()
        email = input("Email: ").strip()
        display_name = input("Display name: ").strip()
        role = input("Role (merchant/support/admin): ").strip()
        password = getpass.getpass("Password (min 12 chars): ")
        user = create_user(
            db_module.get_db(),
            email=email,
            display_name=display_name,
            role=role,
            password=password,
        )
        print(f"Created {user['role']} account {user['email']} (id {user['id']}).")

    @app.cli.command("verify-audit")
    def verify_audit_command():
        """Verify the audit log hash chain."""
        ok, message, total = verify_audit_chain(db_module.get_db())
        print(f"{'OK' if ok else 'FAILED'}: {message} ({total} entries)")
        if not ok:
            raise SystemExit(1)

    return app
