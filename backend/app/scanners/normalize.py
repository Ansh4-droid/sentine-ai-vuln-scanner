"""Drop scanner output that leaves the authorized scope."""

from __future__ import annotations

import hashlib
import re

from ..services.owasp import classify
from ..utils.scope import ScopeError, host_in_scope, normalize_host, parse_http_url

LABEL_RE = re.compile(r"[^a-zA-Z0-9 ._\-+/]")
SEVERITIES = {"critical", "high", "medium", "low", "informational"}


def clean_label(value: str, limit: int = 80) -> str:
    return LABEL_RE.sub("", value or "").strip()[:limit]


def finding_key(tool: str, title: str, url: str) -> str:
    raw = f"{tool}|{title.strip().lower()}|{url.strip().lower()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def _url_allowed(url: str, root: str, includes: list[str], excludes: list[str]) -> bool:
    try:
        host, _scheme, _port = parse_http_url(url)
    except ScopeError:
        return False
    return host_in_scope(host, root, includes, excludes)


def sanitize_result(result: dict, root: str, includes: list[str], excludes: list[str]) -> dict:
    clean = {"subdomains": [], "endpoints": [], "assets": [], "technologies": [], "findings": []}
    seen_hosts = set()
    for item in result.get("subdomains") or []:
        host = normalize_host(str(item.get("hostname") or ""))
        if not host or host in seen_hosts or not host_in_scope(host, root, includes, excludes):
            continue
        seen_hosts.add(host)
        clean["subdomains"].append({"hostname": host, "source": clean_label(str(item.get("source") or ""), 40)})
    seen_urls = set()
    for item in result.get("endpoints") or []:
        url = str(item.get("url") or "").strip()
        if not url or url in seen_urls or not _url_allowed(url, root, includes, excludes):
            continue
        seen_urls.add(url)
        status = item.get("status_code")
        clean["endpoints"].append(
            {
                "url": url[:500],
                "method": "GET",
                "status_code": status if isinstance(status, int) else None,
                "source": clean_label(str(item.get("source") or ""), 40),
            }
        )
    for item in result.get("assets") or []:
        url = str(item.get("url") or "").strip()
        host = normalize_host(str(item.get("host") or ""))
        if url and not _url_allowed(url, root, includes, excludes):
            continue
        if host and not host_in_scope(host, root, includes, excludes):
            continue
        if not url and not host:
            continue
        clean["assets"].append(
            {
                "host": host,
                "url": url[:500],
                "status_code": item.get("status_code") if isinstance(item.get("status_code"), int) else None,
                "is_live": bool(item.get("is_live")),
                "port": item.get("port") if isinstance(item.get("port"), int) else None,
                "ip": "",
            }
        )
    for item in result.get("technologies") or []:
        name = clean_label(str(item.get("name") or ""), 80)
        if not name:
            continue
        clean["technologies"].append(
            {
                "name": name,
                "version": clean_label(str(item.get("version") or ""), 40),
                "source": clean_label(str(item.get("source") or ""), 40),
                "host": normalize_host(str(item.get("host") or "")),
            }
        )
    for item in result.get("findings") or []:
        url = str(item.get("affected_url") or "").strip()
        if url and not _url_allowed(url, root, includes, excludes):
            continue
        title = clean_label(str(item.get("title") or "Untitled finding"), 200) or "Untitled finding"
        tool = clean_label(str(item.get("detection_tool") or "scanner"), 40)
        description = str(item.get("description") or "")[:4000]
        web, api = classify(title, description, tool)
        severity = str(item.get("severity") or "informational").lower()
        if severity not in SEVERITIES:
            severity = "informational"
        clean["findings"].append(
            {
                "vuln_key": finding_key(tool, title, url),
                "title": title,
                "description": description,
                "severity": severity,
                "cvss": item.get("cvss") if isinstance(item.get("cvss"), (int, float)) else None,
                "affected_url": url[:500],
                "detection_tool": tool,
                "owasp_web": web,
                "owasp_api": api,
                "confidence": str(item.get("confidence") or "medium")[:20],
                "remediation": str(item.get("remediation") or "")[:4000],
                "evidence": str(item.get("evidence") or "")[:4000],
            }
        )
    return clean
