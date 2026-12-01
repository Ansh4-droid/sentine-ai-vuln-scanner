"""Store normalized findings without duplicating an open issue."""

from datetime import datetime, timezone

from ..extensions import db
from ..models.entities import Asset, Endpoint, Subdomain, Technology, Vulnerability, VulnerabilityEvidence


def _now():
    return datetime.now(timezone.utc)


def persist_result(scan, result: dict) -> int:
    target_id = scan.target_id
    for item in result.get("subdomains") or []:
        existing = Subdomain.query.filter_by(target_id=target_id, hostname=item["hostname"]).first()
        if existing is None:
            db.session.add(Subdomain(target_id=target_id, scan_id=scan.id, hostname=item["hostname"], source=item["source"]))
    for item in result.get("endpoints") or []:
        existing = Endpoint.query.filter_by(target_id=target_id, url=item["url"]).first()
        if existing is None:
            db.session.add(
                Endpoint(
                    target_id=target_id,
                    scan_id=scan.id,
                    url=item["url"],
                    method=item.get("method") or "GET",
                    status_code=item.get("status_code"),
                    source=item.get("source") or "",
                )
            )
    for item in result.get("assets") or []:
        url = item.get("url") or f"https://{item.get('host')}"
        existing = Asset.query.filter_by(target_id=target_id, url=url).first()
        if existing is None:
            db.session.add(
                Asset(
                    target_id=target_id,
                    scan_id=scan.id,
                    host=item.get("host") or "",
                    ip=item.get("ip") or "",
                    port=item.get("port"),
                    url=url,
                    status_code=item.get("status_code"),
                    is_live=bool(item.get("is_live")),
                )
            )
        else:
            existing.scan_id = scan.id
            existing.status_code = item.get("status_code")
            existing.is_live = bool(item.get("is_live"))
    for item in result.get("technologies") or []:
        db.session.add(
            Technology(
                target_id=target_id,
                scan_id=scan.id,
                host=item.get("host") or "",
                name=item["name"],
                version=item.get("version") or "",
                source=item.get("source") or "",
            )
        )
    saved = 0
    for item in result.get("findings") or []:
        existing = Vulnerability.query.filter_by(target_id=target_id, vuln_key=item["vuln_key"]).first()
        if existing:
            existing.last_detected = _now()
            existing.scan_id = scan.id
            if existing.status == "resolved":
                existing.status = "open"
            if item.get("evidence"):
                db.session.add(
                    VulnerabilityEvidence(
                        vulnerability_id=existing.id,
                        evidence_type="scanner",
                        content=item["evidence"],
                    )
                )
            saved += 1
            continue
        vuln = Vulnerability(
            target_id=target_id,
            scan_id=scan.id,
            vuln_key=item["vuln_key"],
            title=item["title"],
            description=item["description"],
            severity=item["severity"],
            cvss=item.get("cvss"),
            affected_url=item.get("affected_url") or "",
            detection_tool=item.get("detection_tool") or "",
            owasp_web=item.get("owasp_web") or "",
            owasp_api=item.get("owasp_api") or "",
            confidence=item.get("confidence") or "medium",
            remediation=item.get("remediation") or "",
            first_detected=_now(),
            last_detected=_now(),
        )
        db.session.add(vuln)
        db.session.flush()
        if item.get("evidence"):
            db.session.add(
                VulnerabilityEvidence(vulnerability_id=vuln.id, evidence_type="scanner", content=item["evidence"])
            )
        saved += 1
    return saved
