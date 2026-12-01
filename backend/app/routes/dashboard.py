"""Dashboard statistics."""

from flask import Blueprint, g, jsonify

from ..services.dashboard import stats_for
from ..utils.security import auth_required

bp = Blueprint("dashboard", __name__)


@bp.get("/stats")
@auth_required()
def stats():
    return jsonify(stats_for(g.user))
