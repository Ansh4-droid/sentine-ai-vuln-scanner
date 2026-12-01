"""Report generation and download."""

from pathlib import Path

from flask import Blueprint, current_app, g, jsonify, request, send_file

from ..extensions import db
from ..models.entities import Report, Scan
from ..reports.generator import write_report
from ..services.dashboard import can_see_target
from ..utils.audit import record
from ..utils.security import auth_required

bp = Blueprint("reports", __name__)
FORMATS = {"pdf", "html", "json"}


@bp.get("")
@auth_required()
def list_reports():
    query = Report.query
    if g.user.role != "admin":
        query = query.filter_by(user_id=g.user.id)
    rows = query.order_by(Report.created_at.desc()).limit(100).all()
    return jsonify({"reports": [item.to_dict() for item in rows]})


@bp.post("")
@auth_required(("admin", "analyst"))
def create_report():
    data = request.get_json(silent=True) or {}
    report_format = str(data.get("format") or "").lower()
    if report_format not in FORMATS:
        return jsonify({"error": "Choose a pdf, html, or json report."}), 400
    scan = db.session.get(Scan, str(data.get("scan_id") or ""))
    if scan is None or not can_see_target(g.user, scan.target):
        return jsonify({"error": "Scan not found."}), 404
    report = Report(user_id=g.user.id, scan_id=scan.id, format=report_format, file_path="")
    db.session.add(report)
    db.session.flush()
    try:
        report.file_path = write_report(scan, report_format, report.id)
    except Exception as exc:  # noqa: BLE001
        db.session.rollback()
        return jsonify({"error": f"The report could not be written: {exc.__class__.__name__}."}), 500
    db.session.commit()
    record(g.user.id, "report_create", report.id)
    return jsonify({"report": report.to_dict()}), 201


@bp.get("/<report_id>/download")
@auth_required()
def download(report_id):
    report = db.session.get(Report, report_id)
    if report is None or (g.user.role != "admin" and report.user_id != g.user.id):
        return jsonify({"error": "Report not found."}), 404
    root = Path(current_app.config["REPORT_DIR"]).resolve()
    path = Path(report.file_path).resolve()
    if root not in path.parents or not path.is_file():
        return jsonify({"error": "Report file is not available."}), 404
    return send_file(path, as_attachment=True, download_name=f"scan-report-{report.id[:8]}.{report.format}")
