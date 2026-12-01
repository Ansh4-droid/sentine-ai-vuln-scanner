"""Scan creation, history, cancellation, and recon results."""

import json

from flask import Blueprint, current_app, g, jsonify, request

from ..extensions import db
from ..models.entities import Asset, Endpoint, Scan, Subdomain, Target, Technology
from ..scanners import ALLOWED_TOOLS
from ..services.dashboard import can_see_target
from ..services.orchestrator import tools_for
from ..tasks.worker import launch_scan
from ..utils.audit import record
from ..utils.rate_limit import allow
from ..utils.security import auth_required

bp = Blueprint("scans", __name__)
SCAN_TYPES = {"recon", "web", "api", "selected", "custom"}


def _scan_or_404(scan_id: str):
    scan = db.session.get(Scan, scan_id)
    if scan is None or not can_see_target(g.user, scan.target):
        return None
    return scan


@bp.get("")
@auth_required()
def list_scans():
    query = Scan.query
    if g.user.role != "admin":
        query = query.filter_by(user_id=g.user.id)
    rows = query.order_by(Scan.created_at.desc()).limit(100).all()
    return jsonify({"scans": [item.to_dict() for item in rows]})


@bp.post("")
@auth_required(("admin", "analyst"))
def create_scan():
    if not allow(f"scan:{g.user.id}", 10, 3600):
        return jsonify({"error": "Scan creation limit reached for this hour."}), 429
    running = Scan.query.filter_by(user_id=g.user.id, status="running").count()
    if running >= int(current_app.config["MAX_CONCURRENT_SCANS"]):
        return jsonify({"error": "A scan is already running. Wait for it to finish or cancel it."}), 409
    data = request.get_json(silent=True) or {}
    scan_type = str(data.get("scan_type") or "")
    if scan_type not in SCAN_TYPES:
        return jsonify({"error": "Choose a recon, web, api, selected, or custom scan."}), 400
    target = db.session.get(Target, str(data.get("target_id") or ""))
    if not can_see_target(g.user, target):
        return jsonify({"error": "Target not found."}), 404
    if not target.authorization_accepted:
        return jsonify({"error": "This target is not authorized for scanning."}), 400
    requested = data.get("tools") if isinstance(data.get("tools"), list) else []
    requested = [str(item) for item in requested]
    if any(item not in ALLOWED_TOOLS for item in requested):
        return jsonify({"error": "One of the selected tools is not available."}), 400
    tools = tools_for(scan_type, requested)
    if not tools:
        return jsonify({"error": "Select at least one tool."}), 400
    scan = Scan(
        user_id=g.user.id,
        target_id=target.id,
        scan_type=scan_type,
        status="queued",
        tools_json=json.dumps(tools),
        current_stage="queued",
    )
    db.session.add(scan)
    db.session.commit()
    record(g.user.id, "scan_create", f"{scan_type}:{target.domain}")
    launch_scan(current_app, scan.id)
    return jsonify({"scan": scan.to_dict(include_tasks=True)}), 201


@bp.get("/<scan_id>")
@auth_required()
def get_scan(scan_id):
    scan = _scan_or_404(scan_id)
    if scan is None:
        return jsonify({"error": "Scan not found."}), 404
    return jsonify({"scan": scan.to_dict(include_tasks=True), "logs": [item.to_dict() for item in scan.logs]})


@bp.post("/<scan_id>/cancel")
@auth_required(("admin", "analyst"))
def cancel_scan(scan_id):
    scan = _scan_or_404(scan_id)
    if scan is None:
        return jsonify({"error": "Scan not found."}), 404
    if scan.status in {"completed", "failed", "cancelled"}:
        return jsonify({"scan": scan.to_dict()})
    scan.cancel_requested = True
    if scan.status == "queued":
        scan.status = "cancelled"
        scan.current_stage = "cancelled"
    db.session.commit()
    record(g.user.id, "scan_cancel", scan.id)
    return jsonify({"scan": scan.to_dict(include_tasks=True)})


@bp.get("/target/<target_id>/recon")
@auth_required()
def recon(target_id):
    target = db.session.get(Target, target_id)
    if not can_see_target(g.user, target):
        return jsonify({"error": "Target not found."}), 404
    return jsonify(
        {
            "target": target.to_dict(),
            "subdomains": [item.to_dict() for item in Subdomain.query.filter_by(target_id=target.id).all()],
            "endpoints": [item.to_dict() for item in Endpoint.query.filter_by(target_id=target.id).limit(300).all()],
            "assets": [item.to_dict() for item in Asset.query.filter_by(target_id=target.id).all()],
            "technologies": [item.to_dict() for item in Technology.query.filter_by(target_id=target.id).limit(200).all()],
        }
    )
