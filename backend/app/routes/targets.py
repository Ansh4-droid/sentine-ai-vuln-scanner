"""Authorized target management."""

from datetime import datetime, timezone

from flask import Blueprint, g, jsonify, request

from ..extensions import db
from ..models.entities import Target, TargetScope
from ..services.dashboard import can_see_target
from ..utils.audit import record
from ..utils.scope import host_in_scope, normalize_host, valid_domain
from ..utils.security import auth_required

bp = Blueprint("targets", __name__)


def _target_or_404(target_id: str):
    target = db.session.get(Target, target_id)
    if not can_see_target(g.user, target):
        return None
    return target


@bp.get("")
@auth_required()
def list_targets():
    query = Target.query
    if g.user.role != "admin":
        query = query.filter_by(user_id=g.user.id)
    rows = query.order_by(Target.created_at.desc()).all()
    return jsonify({"targets": [item.to_dict() for item in rows]})


@bp.post("")
@auth_required(("admin", "analyst"))
def create_target():
    data = request.get_json(silent=True) or {}
    name = str(data.get("name") or "").strip()[:120]
    domain = normalize_host(str(data.get("domain") or ""))
    local_lab = bool(data.get("local_lab"))
    if not name:
        return jsonify({"error": "A target name is required."}), 400
    if not valid_domain(domain, allow_local=local_lab):
        return jsonify({"error": "Enter a domain you are authorized to test. Public IP addresses are not accepted."}), 400
    if local_lab and domain not in {"localhost", "127.0.0.1"}:
        return jsonify({"error": "Local lab mode only allows localhost or 127.0.0.1."}), 400
    if not data.get("authorization_accepted"):
        return jsonify({"error": "Confirm that you own this target or have written authorization."}), 400
    reference = str(data.get("authorization_reference") or "").strip()
    if len(reference) < 10:
        return jsonify({"error": "Add an authorization reference of at least 10 characters."}), 400
    port = data.get("port")
    if port in ("", None):
        port = None
    else:
        try:
            port = int(port)
        except (TypeError, ValueError):
            return jsonify({"error": "Port must be a number."}), 400
        if not 1 <= port <= 65535:
            return jsonify({"error": "Port must be between 1 and 65535."}), 400
    runtime = data.get("max_runtime") or 900
    try:
        runtime = max(30, min(int(runtime), 900))
    except (TypeError, ValueError):
        return jsonify({"error": "Scan limit must be a number of seconds."}), 400
    target = Target(
        user_id=g.user.id,
        name=name,
        domain=domain,
        port=port,
        use_https=bool(data.get("use_https", True)) and not local_lab,
        local_lab=local_lab,
        authorization_accepted=True,
        authorization_reference=reference[:500],
        authorized_at=datetime.now(timezone.utc),
        max_runtime=runtime,
        notes=str(data.get("notes") or "")[:2000],
    )
    db.session.add(target)
    db.session.flush()
    db.session.add(TargetScope(target_id=target.id, host=domain, rule="include"))
    db.session.commit()
    record(g.user.id, "target_create", domain)
    return jsonify({"target": target.to_dict()}), 201


@bp.get("/<target_id>")
@auth_required()
def get_target(target_id):
    target = _target_or_404(target_id)
    if target is None:
        return jsonify({"error": "Target not found."}), 404
    return jsonify({"target": target.to_dict()})


@bp.put("/<target_id>")
@auth_required(("admin", "analyst"))
def update_target(target_id):
    target = _target_or_404(target_id)
    if target is None:
        return jsonify({"error": "Target not found."}), 404
    data = request.get_json(silent=True) or {}
    if "name" in data:
        name = str(data.get("name") or "").strip()[:120]
        if not name:
            return jsonify({"error": "A target name is required."}), 400
        target.name = name
    if "notes" in data:
        target.notes = str(data.get("notes") or "")[:2000]
    if "max_runtime" in data:
        try:
            target.max_runtime = max(30, min(int(data.get("max_runtime")), 900))
        except (TypeError, ValueError):
            return jsonify({"error": "Scan limit must be a number of seconds."}), 400
    if "use_https" in data and not target.local_lab:
        target.use_https = bool(data.get("use_https"))
    if "port" in data:
        port = data.get("port")
        if port in ("", None):
            target.port = None
        else:
            try:
                port = int(port)
            except (TypeError, ValueError):
                return jsonify({"error": "Port must be a number."}), 400
            if not 1 <= port <= 65535:
                return jsonify({"error": "Port must be between 1 and 65535."}), 400
            target.port = port
    db.session.commit()
    record(g.user.id, "target_update", target.domain)
    return jsonify({"target": target.to_dict()})


@bp.put("/<target_id>/scope")
@auth_required(("admin", "analyst"))
def update_scope(target_id):
    target = _target_or_404(target_id)
    if target is None:
        return jsonify({"error": "Target not found."}), 404
    data = request.get_json(silent=True) or {}
    includes = data.get("includes") or [target.domain]
    excludes = data.get("excludes") or []
    if not isinstance(includes, list) or not isinstance(excludes, list):
        return jsonify({"error": "Includes and excludes must be lists of hosts."}), 400
    cleaned = []
    for rule, values in (("include", includes), ("exclude", excludes)):
        for value in values:
            host = normalize_host(str(value))
            if not host_in_scope(host, target.domain, [target.domain], []):
                return jsonify({"error": f"{host or 'blank host'} is outside {target.domain}."}), 400
            cleaned.append((host, rule))
    TargetScope.query.filter_by(target_id=target.id).delete()
    for host, rule in cleaned:
        db.session.add(TargetScope(target_id=target.id, host=host, rule=rule))
    db.session.commit()
    record(g.user.id, "target_scope", target.domain)
    return jsonify({"target": target.to_dict()})


@bp.delete("/<target_id>")
@auth_required(("admin", "analyst"))
def delete_target(target_id):
    target = _target_or_404(target_id)
    if target is None:
        return jsonify({"error": "Target not found."}), 404
    domain = target.domain
    db.session.delete(target)
    db.session.commit()
    record(g.user.id, "target_delete", domain)
    return jsonify({"ok": True})
