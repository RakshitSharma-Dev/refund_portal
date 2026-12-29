from __future__ import annotations

from flask import Blueprint, g, redirect, url_for

from ..security import login_required

bp = Blueprint("home", __name__)


@bp.get("/")
@login_required
def index():
    if g.user["role"] == "merchant":
        return redirect(url_for("merchant.dashboard"))
    return redirect(url_for("staff.queue"))
