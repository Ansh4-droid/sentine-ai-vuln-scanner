from html import escape
from pathlib import Path


def write_html(payload: dict, path: Path) -> str:
    findings = "".join(
        f"<tr><td>{escape(item['severity'])}</td><td>{escape(item['title'])}</td>"
        f"<td>{escape(item['affected_url'])}</td><td>{escape(item['evidence'])}</td></tr>"
        for item in payload["findings"]
    )
    html = f"""<!doctype html><html><head><meta charset="utf-8"><title>SentinelAI report</title>
<style>body{{font-family:Arial;margin:40px;color:#172033}}table{{width:100%;border-collapse:collapse}}
th,td{{border:1px solid #ccd;padding:8px;text-align:left}}.note{{background:#eef3ff;padding:12px}}</style></head>
<body><h1>SentinelAI Security Report</h1><p class="note">AI commentary is advisory. Findings are based on deterministic scanner evidence.</p>
<h2>Target</h2><p>{escape(payload['target_url'])}</p><h2>Findings</h2>
<table><thead><tr><th>Severity</th><th>Title</th><th>URL</th><th>Evidence</th></tr></thead>
<tbody>{findings or '<tr><td colspan="4">No findings recorded.</td></tr>'}</tbody></table></body></html>"""
    path.write_text(html, encoding="utf-8")
    return str(path)
