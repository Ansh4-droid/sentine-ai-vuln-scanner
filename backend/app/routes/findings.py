"""Finding list, detail, status changes, and scan comparison."""

from flask import Blueprint, g, jsonify, request

from ..extensions import db
from ..models.entities import Target, Vulnerability
from ..services.dashboard import can_see_target
from ..utils.audit import record
from ..utils.security import auth_required

bp = Blueprint("findings", __name__)
STATUSES = {"open", "in_progress", "resolved", "accepted_risk", "false_positive"}
SEVERITIES = {"critical", "high", "medium", "low", "informational"}


def _visible():
    query = Vulnerability.query.join(Target)
    if g.user.role != "admin":
        query = query.filter(Target.user_id == g.user.id)
    return query


@bp.get("")
@auth_required()
def list_findings():
    query = _visible()
    severity = request.args.get("severity", "")
    status = request.args.get("status", "")
    target_id = request.args.get("target_id", "")
    search = request.args.get("q", "").strip()[:80]
    if severity in SEVERITIES:
        query = query.filter(Vulnerability.severity == severity)
    if status in STATUSES:
        query = query.filter(Vulnerability.status == status)
    if target_id:
        query = query.filter(Vulnerability.target_id == target_id)
    if search:
        like = f"%{search.replace('%', '').replace('_', '')}%"
        query = query.filter(
            Vulnerability.title.ilike(like) | Vulnerability.affected_url.ilike(like) | Vulnerability.description.ilike(like)
        )
    try:
        limit = min(max(int(request.args.get("limit", 50)), 1), 200)
        offset = max(int(request.args.get("offset", 0)), 0)
    except ValueError:
        return jsonify({"error": "Limit and offset must be numbers."}), 400
    total = query.count()
    rows = query.order_by(Vulnerability.last_detected.desc()).offset(offset).limit(limit).all()
    return jsonify({"total": total, "findings": [item.to_dict() for item in rows]})


@bp.get("/compare")
@auth_required()
def compare():
    left_id = request.args.get("scan_a", "")
    right_id = request.args.get("scan_b", "")
    left = _visible().filter(Vulnerability.scan_id == left_id).all()
    right = _visible().filter(Vulnerability.scan_id == right_id).all()
    left_map = {item.vuln_key: item for item in left}
    right_map = {item.vuln_key: item for item in right}
    return jsonify(
        {
            "only_a": [left_map[key].to_dict() for key in left_map.keys() - right_map.keys()],
            "only_b": [right_map[key].to_dict() for key in right_map.keys() - left_map.keys()],
            "both": [left_map[key].to_dict() for key in left_map.keys() & right_map.keys()],
        }
    )


@bp.get("/<finding_id>")
@auth_required()
def get_finding(finding_id):
    finding = db.session.get(Vulnerability, finding_id)
    if finding is None or not can_see_target(g.user, finding.target):
        return jsonify({"error": "Finding not found."}), 404
    return jsonify({"finding": finding.to_dict(detailed=True)})


@bp.patch("/<finding_id>")
@auth_required(("admin", "analyst"))
def update_finding(finding_id):
    finding = db.session.get(Vulnerability, finding_id)
    if finding is None or not can_see_target(g.user, finding.target):
        return jsonify({"error": "Finding not found."}), 404
    data = request.get_json(silent=True) or {}
    if "status" in data:
        status = str(data.get("status") or "")
        if status not in STATUSES:
            return jsonify({"error": "That status is not available."}), 400
        finding.status = status
    if "notes" in data:
        finding.notes = str(data.get("notes") or "")[:4000]
    if data.get("false_positive") is True:
        finding.status = "false_positive"
    db.session.commit()
    record(g.user.id, "finding_update", finding.id)
    return jsonify({"finding": finding.to_dict(detailed=True)})
