from pathlib import Path
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer


def write_pdf(payload: dict, path: Path) -> str:
    styles = getSampleStyleSheet()
    doc = SimpleDocTemplate(str(path), pagesize=A4, title="SentinelAI report")
    story = [
        Paragraph("SentinelAI Security Report", styles["Title"]),
        Paragraph("AI commentary is advisory. Findings are based on deterministic scanner evidence.", styles["Italic"]),
        Spacer(1, 12),
        Paragraph(f"Target: {payload['target_url']}", styles["Normal"]),
        Spacer(1, 12),
    ]
    if not payload["findings"]:
        story.append(Paragraph("No findings recorded.", styles["Normal"]))
    for item in payload["findings"]:
        story.append(Paragraph(f"{item['severity'].title()}: {item['title']}", styles["Heading3"]))
        story.append(Paragraph(f"URL: {item['affected_url']}", styles["Normal"]))
        story.append(Paragraph(f"Evidence: {item['evidence'][:1500]}", styles["Normal"]))
        story.append(Paragraph(f"Remediation: {item['remediation'][:1500]}", styles["Normal"]))
        story.append(Spacer(1, 8))
    doc.build(story)
    return str(path)
