from __future__ import annotations

import asyncio
from urllib.parse import urldefrag, urljoin, urlsplit

import httpx
from bs4 import BeautifulSoup

from core.scope_validator import ScopeError, same_origin, validate_public_target
from scanner.security_checks import (
    analyze_api_authentication,
    analyze_cors,
    analyze_database_errors,
    analyze_reflected_parameters,
    analyze_session_cookie_security,
)
from scanner.tls_scanner import inspect_tls


class ScanCancelled(Exception):
    pass


class ScanRequestError(RuntimeError):
    pass


async def crawl_target(
    target_url: str,
    max_pages: int = 30,
    timeout: float = 8,
    allow_local: bool = False,
    cancelled=None,
    scan_type: str = "web",
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict:
    origin = validate_public_target(target_url, allow_local)
    pages: list[dict] = []
    endpoints: list[dict] = []
    findings: list[dict] = []
    queue = [target_url]
    visited: set[str] = set()
    if origin[1] == "https":
        findings.extend(await inspect_tls(origin[0], origin[2], timeout=min(timeout, 5)))

    limits = httpx.Limits(max_connections=4, max_keepalive_connections=4)
    async with httpx.AsyncClient(
        follow_redirects=False,
        timeout=timeout,
        limits=limits,
        headers={"User-Agent": "SentinelAI/1.0 authorized-assessment"},
        trust_env=False,
        transport=transport,
    ) as client:
        while queue and len(pages) < max_pages:
            if cancelled and cancelled():
                raise ScanCancelled()
            url = urldefrag(queue.pop(0))[0]
            try:
                validate_public_target(url, allow_local=allow_local)
            except ScopeError:
                continue
            parts = urlsplit(url)
            normalized = f"{parts.scheme}://{parts.netloc}{parts.path or '/'}"
            if parts.query:
                normalized += f"?{parts.query}"
            if normalized in visited or not same_origin(normalized, origin):
                continue
            visited.add(normalized)
            try:
                response = await client.get(normalized)
            except httpx.HTTPError as exc:
                if not pages:
                    raise ScanRequestError(
                        f"The initial target request failed ({exc.__class__.__name__})."
                    ) from exc
                continue

            if 300 <= response.status_code < 400:
                location = response.headers.get("location")
                if location:
                    redirected = urljoin(normalized, location)
                    if same_origin(redirected, origin):
                        queue.append(redirected)
            body = response.text[:500_000]
            headers = {key.lower(): value for key, value in response.headers.items()}
            pages.append({"url": normalized, "status_code": response.status_code, "headers": headers})
            endpoints.append({"endpoint_url": normalized, "HTTP_method": "GET", "status_code": response.status_code})

            if "strict-transport-security" not in headers and origin[1] == "https":
                findings.append(header_finding(normalized, "Missing HSTS", "Cryptographic Failures", "low",
                                               "Strict-Transport-Security was absent.", "Add a valid HSTS header."))
            if "content-security-policy" not in headers:
                findings.append(header_finding(normalized, "Missing Content-Security-Policy",
                                               "Security Misconfiguration", "medium",
                                               "Content-Security-Policy was absent.", "Implement a restrictive CSP."))
            if "x-content-type-options" not in headers:
                findings.append(header_finding(normalized, "Missing X-Content-Type-Options",
                                               "Security Misconfiguration", "low",
                                               "X-Content-Type-Options was absent.", "Set X-Content-Type-Options: nosniff"))
            if "x-frame-options" not in headers and "frame-ancestors" not in headers.get("content-security-policy", "").lower():
                findings.append(header_finding(normalized, "Missing clickjacking protection",
                                               "Security Misconfiguration", "low",
                                               "Neither X-Frame-Options nor CSP frame-ancestors was present.",
                                               "Set X-Frame-Options or CSP frame-ancestors."))
            findings.extend(analyze_cors(headers, normalized))
            findings.extend(analyze_database_errors(normalized, body))
            findings.extend(analyze_reflected_parameters(normalized, body, headers.get("content-type", "")))
            findings.extend(analyze_session_cookie_security(response.headers.get_list("set-cookie"), normalized))
            if scan_type == "api":
                findings.extend(analyze_api_authentication(normalized, response.status_code, headers))

            soup = BeautifulSoup(body, "html.parser")
            for link in soup.find_all("a", href=True):
                discovered = urljoin(normalized, link["href"])
                if same_origin(discovered, origin) and len(queue) + len(visited) < max_pages * 3:
                    queue.append(discovered)
            for form in soup.find_all("form", action=True):
                if str(form.get("method", "get")).lower() != "get":
                    continue
                discovered = urljoin(normalized, str(form["action"]))
                if same_origin(discovered, origin) and len(queue) + len(visited) < max_pages * 3:
                    queue.append(discovered)
            await asyncio.sleep(0.5)
    return deduplicate({"pages": pages, "endpoints": endpoints, "findings": findings})


def header_finding(url: str, title: str, category: str, severity: str, evidence: str, remediation: str) -> dict:
    return {
        "title": title,
        "category": category,
        "severity": severity,
        "confidence": "high",
        "description": evidence,
        "evidence": evidence,
        "remediation": remediation,
        "affected_url": url,
        "verification_status": "deterministic",
    }


def deduplicate(result: dict) -> dict:
    findings = []
    seen = set()
    for finding in result["findings"]:
        key = (finding["title"], finding["affected_url"])
        if key not in seen:
            seen.add(key)
            findings.append(finding)
    return result
