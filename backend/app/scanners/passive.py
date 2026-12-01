"""Built-in passive checks. GET requests only; no exploit payloads."""

from __future__ import annotations

import re
from html import unescape
from urllib.parse import urljoin, urlsplit

import requests

from ..utils.scope import ScopeError, assert_url_in_scope

USER_AGENT = "AI-Vulnerability-Scanner/1.0 (authorized passive review)"
LINK_RE = re.compile(r"""(?:href|src)\s*=\s*["']([^"'#>\s]+)""", re.I)
GENERATOR_RE = re.compile(r"""<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)""", re.I)
TAG_HINTS = ("jquery", "react", "vue", "angular", "bootstrap", "wordpress", "django", "laravel", "express")


def _headers(raw: dict) -> dict[str, str]:
    return {str(key).lower(): str(value) for key, value in raw.items()}


def _finding(title, description, severity, url, evidence, remediation, confidence="high", cvss=None) -> dict:
    return {
        "title": title,
        "description": description,
        "severity": severity,
        "cvss": cvss,
        "affected_url": url,
        "detection_tool": "passive-http",
        "confidence": confidence,
        "evidence": evidence,
        "remediation": remediation,
    }


def evaluate_response(url: str, status_code: int, headers: dict, cookies: list[str], body_text: str) -> dict:
    """Turn one observed response into findings, technologies, and same-origin links."""
    hdrs = _headers(headers)
    findings = []
    scheme = urlsplit(url).scheme
    if scheme == "http":
        findings.append(
            _finding(
                "Application served over cleartext HTTP",
                "The authorized URL responded over HTTP, so browser traffic is not protected by TLS.",
                "medium",
                url,
                f"Scheme is http and the status code was {status_code}.",
                "Serve the application over HTTPS and redirect cleartext requests.",
                cvss=4.8,
            )
        )
    if scheme == "https" and "strict-transport-security" not in hdrs:
        findings.append(
            _finding(
                "Missing Strict-Transport-Security",
                "The HTTPS response did not include HSTS.",
                "low",
                url,
                "The Strict-Transport-Security header was absent.",
                "Add a Strict-Transport-Security header with a suitable max-age after confirming HTTPS works.",
                cvss=3.7,
            )
        )
    if "content-security-policy" not in hdrs:
        findings.append(
            _finding(
                "Missing Content-Security-Policy",
                "The response did not include a Content-Security-Policy header.",
                "low",
                url,
                "The Content-Security-Policy header was absent.",
                "Define a Content-Security-Policy that matches the application's scripts, styles, and connections.",
                cvss=3.1,
            )
        )
    frame = hdrs.get("x-frame-options", "")
    csp = hdrs.get("content-security-policy", "")
    if not frame and "frame-ancestors" not in csp:
        findings.append(
            _finding(
                "Missing clickjacking protection",
                "Neither X-Frame-Options nor a CSP frame-ancestors directive was present.",
                "low",
                url,
                "X-Frame-Options was absent and frame-ancestors was not observed.",
                "Set X-Frame-Options or a CSP frame-ancestors directive so other sites cannot frame this page.",
                cvss=3.1,
            )
        )
    if "x-content-type-options" not in hdrs:
        findings.append(
            _finding(
                "Missing X-Content-Type-Options",
                "The response did not set X-Content-Type-Options.",
                "informational",
                url,
                "The X-Content-Type-Options header was absent.",
                "Set X-Content-Type-Options to nosniff.",
            )
        )
    server = hdrs.get("server", "")
    powered = hdrs.get("x-powered-by", "")
    if re.search(r"\d", server) or powered:
        shown = ", ".join(part for part in (f"Server: {server}" if server else "", f"X-Powered-By: {powered}" if powered else "") if part)
        findings.append(
            _finding(
                "Technology version disclosed in headers",
                "A response header reveals server or framework details.",
                "informational",
                url,
                shown[:500],
                "Remove version details from public Server and X-Powered-By headers.",
                confidence="medium",
            )
        )
    origin = hdrs.get("access-control-allow-origin", "")
    credentials = hdrs.get("access-control-allow-credentials", "")
    if origin == "*" and credentials.lower() == "true":
        findings.append(
            _finding(
                "CORS allows credentials from any origin",
                "The response combined a wildcard CORS origin with credentialed responses.",
                "high",
                url,
                "Access-Control-Allow-Origin is * and Access-Control-Allow-Credentials is true.",
                "Allow only trusted origins and do not combine a wildcard origin with credentials.",
                cvss=7.5,
            )
        )
    elif origin == "https://authorized-scan.invalid":
        findings.append(
            _finding(
                "CORS reflects an arbitrary origin",
                "The server reflected an origin that is not part of the application.",
                "high" if credentials.lower() == "true" else "medium",
                url,
                f"Access-Control-Allow-Origin reflected the probe origin. Credentials header: {credentials or 'absent'}.",
                "Return Access-Control-Allow-Origin only for an explicit allow list of origins.",
                cvss=6.5,
            )
        )
    for cookie in cookies:
        lower = cookie.lower()
        if "httponly" not in lower:
            findings.append(
                _finding(
                    "Cookie without HttpOnly",
                    "A Set-Cookie header was observed without the HttpOnly attribute.",
                    "medium",
                    url,
                    cookie[:300],
                    "Mark session cookies HttpOnly so browser script cannot read them.",
                    cvss=5.3,
                )
            )
        if scheme == "https" and "secure" not in lower:
            findings.append(
                _finding(
                    "Cookie without Secure",
                    "A Set-Cookie header on an HTTPS response was missing the Secure attribute.",
                    "medium",
                    url,
                    cookie[:300],
                    "Mark cookies Secure so browsers send them only over HTTPS.",
                    cvss=4.8,
                )
            )
    technologies = []
    if server:
        technologies.append({"name": server[:80], "version": "", "source": "passive-http"})
    if powered:
        technologies.append({"name": powered[:80], "version": "", "source": "passive-http"})
    generator = GENERATOR_RE.search(body_text or "")
    if generator:
        technologies.append({"name": unescape(generator.group(1))[:80], "version": "", "source": "passive-http"})
    lowered_body = (body_text or "").lower()
    for hint in TAG_HINTS:
        if hint in lowered_body:
            technologies.append({"name": hint, "version": "", "source": "passive-http"})
    endpoints = []
    host = urlsplit(url).hostname
    for match in LINK_RE.findall(body_text or "")[:40]:
        absolute = urljoin(url, match)
        parts = urlsplit(absolute)
        if parts.scheme in {"http", "https"} and parts.hostname == host:
            endpoints.append({"url": absolute[:500], "method": "GET", "status_code": None, "source": "passive-http"})
    assets = [
        {
            "host": host or "",
            "url": url,
            "status_code": status_code,
            "is_live": 200 <= status_code < 400,
            "port": urlsplit(url).port,
        }
    ]
    return {"findings": findings, "technologies": technologies, "endpoints": endpoints[:30], "assets": assets, "subdomains": []}


def run_passive(url: str, root: str, includes: list[str], excludes: list[str], local_lab: bool, timeout: int = 12) -> dict:
    safe_url = assert_url_in_scope(url, root, includes, excludes, local_lab)
    session = requests.Session()
    session.trust_env = False
    try:
        response = session.get(
            safe_url,
            headers={"User-Agent": USER_AGENT, "Origin": "https://authorized-scan.invalid"},
            timeout=timeout,
            allow_redirects=False,
            stream=True,
        )
        chunks = []
        size = 0
        for chunk in response.iter_content(4096):
            if not chunk:
                continue
            chunks.append(chunk)
            size += len(chunk)
            if size >= 65536:
                break
        body = b"".join(chunks)[:65536].decode("utf-8", "replace")
        cookies = []
        raw_headers = getattr(response.raw, "headers", None)
        if raw_headers is not None and hasattr(raw_headers, "getlist"):
            cookies = list(raw_headers.getlist("Set-Cookie"))
        if not cookies and response.headers.get("Set-Cookie"):
            cookies = [response.headers.get("Set-Cookie")]
        result = evaluate_response(safe_url, response.status_code, dict(response.headers), cookies, body)
        result["status"] = "completed"
        result["message"] = f"Passive review completed with status {response.status_code}."
        response.close()
        return result
    except ScopeError:
        raise
    except requests.RequestException as exc:
        return {
            "status": "failed",
            "message": f"The target did not return a response: {exc.__class__.__name__}.",
            "findings": [],
            "technologies": [],
            "endpoints": [],
            "assets": [],
            "subdomains": [],
        }
    finally:
        session.close()
