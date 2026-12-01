"""User settings and audit history."""

import re

from flask import Blueprint, g, jsonify, request

from ..ai.ollama_client import AIError, assert_local_ollama
from ..extensions import db
from ..models.entities import AuditLog, UserSetting
from ..utils.security import auth_required

bp = Blueprint("settings", __name__)
MODEL_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,80}$")


@bp.get("")
@auth_required()
def get_settings():
    setting = g.user.setting or UserSetting(user_id=g.user.id)
    return jsonify({"settings": setting.to_dict()})


@bp.put("")
@auth_required()
def update_settings():
    data = request.get_json(silent=True) or {}
    setting = g.user.setting
    if setting is None:
        setting = UserSetting(user_id=g.user.id)
        db.session.add(setting)
    model = str(data.get("ollama_model") or setting.ollama_model)
    base = str(data.get("ollama_base_url") or setting.ollama_base_url)
    if not MODEL_RE.match(model):
        return jsonify({"error": "Model names can use letters, numbers, dot, colon, dash, and underscore."}), 400
    try:
        setting.ollama_base_url = assert_local_ollama(base)
    except AIError as exc:
        return jsonify({"error": str(exc)}), 400
    setting.ollama_model = model
    db.session.commit()
    return jsonify({"settings": setting.to_dict()})


@bp.get("/audit")
@auth_required()
def audit():
    query = AuditLog.query.filter_by(user_id=g.user.id).order_by(AuditLog.created_at.desc()).limit(30)
    return jsonify({"events": [item.to_dict() for item in query.all()]})
