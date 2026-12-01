"""Dashboard aggregates. Every number comes from the database."""

from sqlalchemy import func

from ..extensions import db
from ..models.entities import Asset, Scan, Target, Vulnerability
from ..utils.security import owns


def _visible_targets(user):
    query = Target.query
    if user.role != "admin":
        query = query.filter(Target.user_id == user.id)
    return query


def stats_for(user) -> dict:
    target_ids = [item.id for item in _visible_targets(user).all()]
    if not target_ids:
        empty = [
            {"name": "Critical", "value": 0},
            {"name": "High", "value": 0},
            {"name": "Medium", "value": 0},
            {"name": "Low", "value": 0},
            {"name": "Informational", "value": 0},
        ]
        return {
            "totals": {"targets": 0, "scans": 0, "assets": 0, "vulnerabilities": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0},
            "severity_distribution": empty,
            "owasp_distribution": [],
            "vulnerable_assets": [],
            "recent_findings": [],
            "scan_history": [],
        }
    findings = Vulnerability.query.filter(Vulnerability.target_id.in_(target_ids))
    counts = dict(
        db.session.query(Vulnerability.severity, func.count(Vulnerability.id))
        .filter(Vulnerability.target_id.in_(target_ids))
        .group_by(Vulnerability.severity)
        .all()
    )
    severity_rows = [
        {"name": label, "value": counts.get(key, 0)}
        for key, label in (
            ("critical", "Critical"),
            ("high", "High"),
            ("medium", "Medium"),
            ("low", "Low"),
            ("informational", "Informational"),
        )
    ]
    owasp_rows = (
        db.session.query(Vulnerability.owasp_web, func.count(Vulnerability.id))
        .filter(Vulnerability.target_id.in_(target_ids), Vulnerability.owasp_web != "")
        .group_by(Vulnerability.owasp_web)
        .order_by(func.count(Vulnerability.id).desc())
        .limit(8)
        .all()
    )
    asset_rows = (
        db.session.query(Vulnerability.affected_url, func.count(Vulnerability.id))
        .filter(Vulnerability.target_id.in_(target_ids), Vulnerability.affected_url != "")
        .group_by(Vulnerability.affected_url)
        .order_by(func.count(Vulnerability.id).desc())
        .limit(5)
        .all()
    )
    history = (
        db.session.query(func.date(Scan.created_at), func.count(Scan.id))
        .filter(Scan.target_id.in_(target_ids))
        .group_by(func.date(Scan.created_at))
        .order_by(func.date(Scan.created_at))
        .all()
    )
    recent = findings.order_by(Vulnerability.last_detected.desc()).limit(8).all()
    return {
        "totals": {
            "targets": len(target_ids),
            "scans": Scan.query.filter(Scan.target_id.in_(target_ids)).count(),
            "assets": Asset.query.filter(Asset.target_id.in_(target_ids)).count(),
            "vulnerabilities": findings.count(),
            "critical": counts.get("critical", 0),
            "high": counts.get("high", 0),
            "medium": counts.get("medium", 0),
            "low": counts.get("low", 0),
            "informational": counts.get("informational", 0),
        },
        "severity_distribution": severity_rows,
        "owasp_distribution": [{"name": name, "value": value} for name, value in owasp_rows],
        "vulnerable_assets": [{"asset": asset, "count": count} for asset, count in asset_rows],
        "recent_findings": [item.to_dict() for item in recent],
        "scan_history": [{"date": str(day), "count": count} for day, count in history],
    }


def can_see_target(user, target: Target | None) -> bool:
    return target is not None and owns(user, target.user_id)
