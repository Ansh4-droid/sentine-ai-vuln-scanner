"""JSON, HTML, and PDF reports. AI text is labeled separately from scanner evidence."""

from __future__ import annotations

import json
from html import escape
from pathlib import Path

from flask import current_app
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

from ..models.entities import AIAnalysis, Endpoint, Subdomain, Technology, Vulnerability


def _load(scan) -> dict:
    findings = Vulnerability.query.filter_by(scan_id=scan.id).all()
    # Include findings last seen on this scan even if first opened earlier.
    if not findings:
        findings = Vulnerability.query.filter_by(target_id=scan.target_id, scan_id=scan.id).all()
    analyses = AIAnalysis.query.filter_by(scan_id=scan.id).all()
    return {
        "scan": scan.to_dict(),
        "target": scan.target.to_dict() if scan.target else {},
        "subdomains": [item.to_dict() for item in Subdomain.query.filter_by(scan_id=scan.id).all()],
        "endpoints": [item.to_dict() for item in Endpoint.query.filter_by(scan_id=scan.id).limit(200).all()],
        "technologies": [item.to_dict() for item in Technology.query.filter_by(scan_id=scan.id).limit(100).all()],
        "findings": [item.to_dict(detailed=True) for item in findings],
        "ai_analyses": [item.to_dict() for item in analyses],
    }


def _html(payload: dict) -> str:
    findings = payload["findings"]
    rows = []
    for item in findings:
        rows.append(
            "<tr>"
            f"<td>{escape(item['severity'])}</td>"
            f"<td>{escape(item['title'])}</td>"
            f"<td>{escape(item['affected_url'])}</td>"
            f"<td>{escape(item['owasp_web'])}</td>"
            f"<td>{escape(item['detection_tool'])}</td>"
            "</tr>"
        )
    ai_blocks = []
    for item in payload["ai_analyses"]:
        ai_blocks.append(
            f"<h3>{escape(item['kind'])} ({escape(item['model'])})</h3>"
            f"<p><em>{escape(item['disclaimer'])}</em></p>"
            f"<pre>{escape(item['content'])}</pre>"
        )
    target = payload["target"]
    scan = payload["scan"]
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Vulnerability report</title>
<style>
body {{ font-family: Georgia, serif; margin: 40px; color: #111; }}
h1 {{ font-family: Segoe UI, sans-serif; }}
table {{ border-collapse: collapse; width: 100%; }}
td, th {{ border: 1px solid #ccc; padding: 8px; text-align: left; vertical-align: top; }}
.note {{ background: #f6f3ff; padding: 12px; }}
</style></head>
<body>
<h1>AI Vulnerability Scanner report</h1>
<p class="note">Scanner observations and AI commentary are separate. AI text is advisory and does not confirm a finding by itself.</p>
<h2>Target</h2>
<p>{escape(target.get("name", ""))} — {escape(target.get("domain", ""))}</p>
<p>Authorization reference: {escape(target.get("authorization_reference", ""))}</p>
<h2>Scan</h2>
<p>Type: {escape(scan.get("scan_type", ""))}. Status: {escape(scan.get("status", ""))}.</p>
<h2>Discovered assets</h2>
<p>Subdomains: {len(payload["subdomains"])}. Endpoints: {len(payload["endpoints"])}. Technologies: {len(payload["technologies"])}.</p>
<h2>Findings</h2>
<table><thead><tr><th>Severity</th><th>Title</th><th>URL</th><th>OWASP web</th><th>Source</th></tr></thead>
<tbody>{''.join(rows) or '<tr><td colspan="5">No findings were stored.</td></tr>'}</tbody></table>
<h2>AI commentary</h2>
{''.join(ai_blocks) or '<p>No AI commentary was saved for this scan.</p>'}
</body></html>"""


def _pdf(path: Path, payload: dict) -> None:
    styles = getSampleStyleSheet()
    doc = SimpleDocTemplate(str(path), pagesize=A4, title="Vulnerability report")
    story = [
        Paragraph("AI Vulnerability Scanner report", styles["Title"]),
        Paragraph("AI commentary is advisory and is not scanner evidence.", styles["Italic"]),
        Spacer(1, 12),
        Paragraph(f"Target: {payload['target'].get('name', '')} ({payload['target'].get('domain', '')})", styles["Normal"]),
        Paragraph(f"Scan status: {payload['scan'].get('status', '')}", styles["Normal"]),
        Spacer(1, 12),
        Paragraph("Findings", styles["Heading2"]),
    ]
    if not payload["findings"]:
        story.append(Paragraph("No findings were stored for this scan.", styles["Normal"]))
    for item in payload["findings"]:
        story.append(Paragraph(f"{item['severity'].title()}: {item['title']}", styles["Heading3"]))
        story.append(Paragraph(f"URL: {item['affected_url'] or 'n/a'}", styles["Normal"]))
        story.append(Paragraph(f"OWASP: {item['owasp_web']}", styles["Normal"]))
        evidence = ""
        if item.get("evidence"):
            evidence = item["evidence"][0].get("content", "")
        story.append(Paragraph(evidence[:1000] or "No evidence text stored.", styles["Normal"]))
        story.append(Paragraph(f"Remediation: {item['remediation'][:800]}", styles["Normal"]))
        story.append(Spacer(1, 8))
    doc.build(story)


def write_report(scan, report_format: str, report_id: str) -> str:
    directory = Path(current_app.config["REPORT_DIR"])
    directory.mkdir(parents=True, exist_ok=True)
    payload = _load(scan)
    path = directory / f"{report_id}.{report_format}"
    if report_format == "json":
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    elif report_format == "html":
        path.write_text(_html(payload), encoding="utf-8")
    elif report_format == "pdf":
        _pdf(path, payload)
    else:
        raise ValueError("Unsupported report format.")
    return str(path)
