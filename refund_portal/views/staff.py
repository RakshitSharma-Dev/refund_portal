from __future__ import annotations

from flask import Blueprint, g, render_template

from ..db import get_db
from ..security import role_required
from ..services import list_staff_queue

bp = Blueprint("staff", __name__)


@bp.get("/queue")
@role_required("support", "admin")
def queue():
    status = "PENDING_SUPPORT" if g.user["role"] == "support" else "PENDING_ADMIN"
    refunds = list_staff_queue(get_db(), status)
    return render_template("staff/queue.html", refunds=refunds, status=status)
