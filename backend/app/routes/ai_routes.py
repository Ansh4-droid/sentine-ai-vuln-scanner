"""Ollama explanations. Results are stored apart from scanner evidence."""

import re

from flask import Blueprint, current_app, g, jsonify, request

from ..ai.ollama_client import AIError, generate, list_models
from ..ai.prompts import finding_prompt, scan_prompt
from ..extensions import db
from ..models.entities import AIAnalysis, UserSetting, Vulnerability
from ..services.dashboard import can_see_target
from ..utils.security import auth_required

bp = Blueprint("ai", __name__)
KINDS = {"explain", "remediation", "false_positive", "impact", "summary"}
MODEL_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,80}$")


def _settings():
    setting = g.user.setting or UserSetting(user_id=g.user.id)
    base = setting.ollama_base_url or current_app.config["OLLAMA_BASE_URL"]
    model = setting.ollama_model or current_app.config["OLLAMA_MODEL"]
    return base, model


@bp.get("/models")
@auth_required()
def models():
    base, _model = _settings()
    try:
        names = list_models(base)
    except AIError as exc:
        return jsonify({"error": str(exc), "models": []}), 502
    return jsonify({"models": names})


@bp.post("/findings/<finding_id>")
@auth_required(("admin", "analyst"))
def analyze_finding(finding_id):
    finding = db.session.get(Vulnerability, finding_id)
    if finding is None or not can_see_target(g.user, finding.target):
        return jsonify({"error": "Finding not found."}), 404
    data = request.get_json(silent=True) or {}
    kind = str(data.get("kind") or "explain")
    if kind not in KINDS:
        return jsonify({"error": "That analysis type is not available."}), 400
    base, model = _settings()
    payload = finding.to_dict(detailed=True)
    evidence_text = "\n".join(item["content"] for item in payload.get("evidence") or [])
    payload["evidence"] = evidence_text
    try:
        result = generate(base, model, finding_prompt(payload, kind), evidence_present=bool(evidence_text.strip()))
    except AIError as exc:
        return jsonify({"error": str(exc)}), 502
    row = AIAnalysis(
        user_id=g.user.id,
        vulnerability_id=finding.id,
        scan_id=finding.scan_id,
        model=result["model"],
        kind=kind,
        content=result["content"],
        disclaimer=result["disclaimer"],
        withheld=result["withheld"],
    )
    db.session.add(row)
    db.session.commit()
    return jsonify({"analysis": row.to_dict()})


@bp.post("/scans/<scan_id>")
@auth_required(("admin", "analyst"))
def analyze_scan(scan_id):
    from ..models.entities import Scan

    scan = db.session.get(Scan, scan_id)
    if scan is None or not can_see_target(g.user, scan.target):
        return jsonify({"error": "Scan not found."}), 404
    findings = Vulnerability.query.filter_by(scan_id=scan.id).all()
    packed = []
    for item in findings:
        body = item.to_dict(detailed=True)
        body["evidence"] = "\n".join(part["content"] for part in body.get("evidence") or [])
        packed.append(body)
    base, model = _settings()
    try:
        result = generate(base, model, scan_prompt(scan.to_dict(), packed), evidence_present=bool(packed))
    except AIError as exc:
        return jsonify({"error": str(exc)}), 502
    row = AIAnalysis(
        user_id=g.user.id,
        scan_id=scan.id,
        model=result["model"],
        kind="executive",
        content=result["content"],
        disclaimer=result["disclaimer"],
        withheld=result["withheld"],
    )
    db.session.add(row)
    db.session.commit()
    return jsonify({"analysis": row.to_dict()})


@bp.post("/chat")
@auth_required(("admin", "analyst"))
def chat():
    data = request.get_json(silent=True) or {}
    message = str(data.get("message") or "").strip()
    if not message or len(message) > 2000:
        return jsonify({"error": "Enter a question of up to 2000 characters."}), 400
    model_override = str(data.get("model") or "")
    base, model = _settings()
    if model_override:
        if not MODEL_RE.match(model_override):
            return jsonify({"error": "That model name is not valid."}), 400
        model = model_override
    finding_id = str(data.get("vulnerability_id") or "")
    evidence_present = False
    prompt = message
    vulnerability_id = None
    if finding_id:
        finding = db.session.get(Vulnerability, finding_id)
        if finding is None or not can_see_target(g.user, finding.target):
            return jsonify({"error": "Finding not found."}), 404
        payload = finding.to_dict(detailed=True)
        evidence_text = "\n".join(item["content"] for item in payload.get("evidence") or [])
        payload["evidence"] = evidence_text
        evidence_present = bool(evidence_text.strip())
        prompt = finding_prompt(payload, "explain") + "\nUser question: " + message
        vulnerability_id = finding.id
    try:
        result = generate(base, model, prompt, evidence_present=evidence_present or not finding_id)
    except AIError as exc:
        return jsonify({"error": str(exc)}), 502
    row = AIAnalysis(
        user_id=g.user.id,
        vulnerability_id=vulnerability_id,
        model=result["model"],
        kind="chat",
        content=result["content"],
        disclaimer=result["disclaimer"],
        withheld=result["withheld"],
    )
    db.session.add(row)
    db.session.commit()
    return jsonify({"analysis": row.to_dict()})
