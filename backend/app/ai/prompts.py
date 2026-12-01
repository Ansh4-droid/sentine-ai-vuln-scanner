"""Prompts for the local Ollama assistant.

The model is instructed to stay inside the supplied evidence and to avoid
exploit instructions. Scanner facts and AI commentary are stored separately.
"""

DISCLAIMER = (
    "AI analysis is advisory and separate from verified scanner evidence. "
    "It can be incomplete or wrong, and it does not confirm a vulnerability on its own."
)

SYSTEM_PROMPT = """You are a defensive security assistant inside an authorized vulnerability scanner.
Follow these rules on every answer:
- Use only the evidence, titles, and URLs provided by the user.
- If the evidence is missing or weak, say the issue is not confirmed.
- Never invent scan results, hosts, credentials, or proof.
- Do not provide exploit steps, attack payloads, or intrusion instructions.
- Explain the business impact and the remediation in plain language.
- Keep web-application and API classifications distinct when both are provided.
- Label your writing as analysis, not as a scanner fact.
"""


def finding_prompt(finding: dict, kind: str) -> str:
    evidence = finding.get("evidence") or "No evidence text was stored."
    asks = {
        "explain": "Explain this finding in simple language.",
        "remediation": "Suggest defensive remediation and a secure configuration approach. Do not include exploit steps.",
        "false_positive": "Assess whether this could be a false positive, based only on the evidence shown.",
        "impact": "Explain the possible business impact if the observation is valid. Do not treat it as confirmed unless the evidence is direct.",
        "summary": "Write a short risk summary for a technical reviewer.",
    }
    question = asks.get(kind, asks["explain"])
    return f"""{question}

Scanner finding (do not add facts that are not here):
Title: {finding.get("title")}
Severity: {finding.get("severity")}
Confidence: {finding.get("confidence")}
Affected URL: {finding.get("affected_url") or "not recorded"}
Detection tool: {finding.get("detection_tool")}
OWASP web: {finding.get("owasp_web") or "unmapped"}
OWASP API: {finding.get("owasp_api") or "unmapped"}
Description: {finding.get("description")}
Evidence: {evidence}
Existing remediation note: {finding.get("remediation") or "none"}
"""


def scan_prompt(scan: dict, findings: list[dict]) -> str:
    lines = []
    for item in findings[:15]:
        lines.append(
            f"- {item.get('severity')} | {item.get('title')} | {item.get('affected_url')} | evidence: {(item.get('evidence') or 'none')[:240]}"
        )
    body = "\n".join(lines) or "- No findings were stored for this scan."
    return f"""Write an executive security summary for people who did not run the scan.
Use only the findings below. If a list is empty, say that no findings were recorded.
Do not claim that any item was exploited or manually confirmed.

Target: {scan.get("domain")}
Scan type: {scan.get("scan_type")}
Status: {scan.get("status")}
Findings:
{body}
"""
