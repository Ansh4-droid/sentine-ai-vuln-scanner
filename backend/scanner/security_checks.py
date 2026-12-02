from __future__ import annotations

import re
from html import unescape
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urlsplit


SQL_ERROR_PATTERNS = (
    re.compile(r"SQL syntax.*MySQL", re.I),
    re.compile(r"Warning.*mysql_", re.I),
    re.compile(r"Unclosed quotation mark after the character string", re.I),
    re.compile(r"Microsoft OLE DB Provider for SQL Server", re.I),
    re.compile(r"PostgreSQL.*ERROR", re.I),
    re.compile(r"SQLite3?::Exception", re.I),
    re.compile(r"ORA-\d{5}", re.I),
    re.compile(r"SQLSTATE\[[0-9A-Z]+\]", re.I),
)

SENSITIVE_COOKIE_NAME = re.compile(
    r"(?:session|sessid|access[_-]?token|refresh[_-]?token|jwt|(?:^|[_-])auth(?:[_-]|$)|(?:^|[_-])sid(?:[_-]|$))",
    re.I,
)


def _finding(title: str, category: str, severity: str, confidence: str,
             evidence: str, remediation: str, url: str) -> dict:
    return {
        "title": title,
        "category": category,
        "severity": severity,
        "confidence": confidence,
        "description": evidence,
        "evidence": evidence[:1000],
        "remediation": remediation,
        "affected_url": url,
        "verification_status": "unverified",
    }


def analyze_cors(headers: dict[str, str], url: str) -> list[dict]:
    origin = headers.get("access-control-allow-origin", "").strip()
    credentials = headers.get("access-control-allow-credentials", "").strip().lower()
    if origin != "*":
        return []
    severity = "low"
    evidence = "Observed Access-Control-Allow-Origin: * on the response."
    if credentials == "true":
        evidence += (
            " Access-Control-Allow-Credentials: true was also present; browsers reject "
            "credentialed CORS responses with a wildcard origin, but review this configuration."
        )
    return [_finding(
        "Wildcard CORS origin observed",
        "Security Misconfiguration",
        severity,
        "medium",
        evidence,
        "Restrict cross-origin access to the specific origins that require it. "
        "This passive observation does not test browser credential behavior.",
        url,
    )]


def analyze_reflected_parameters(url: str, body: str, content_type: str = "text/html") -> list[dict]:
    """Flag naturally reflected query values found in HTML markup or script/style content."""
    media_type = content_type.split(";", 1)[0].strip().lower()
    if media_type not in {"text/html", "application/xhtml+xml"}:
        return []

    class MarkupContextParser(HTMLParser):
        def __init__(self) -> None:
            super().__init__(convert_charrefs=False)
            self.fragments: list[str] = []
            self.raw_text_tag: str | None = None

        def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
            start_tag = self.get_starttag_text()
            if start_tag:
                self.fragments.append(start_tag)
            if tag.lower() in {"script", "style"}:
                self.raw_text_tag = tag.lower()

        def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
            start_tag = self.get_starttag_text()
            if start_tag:
                self.fragments.append(start_tag)

        def handle_endtag(self, tag: str) -> None:
            if tag.lower() == self.raw_text_tag:
                self.raw_text_tag = None

        def handle_data(self, data: str) -> None:
            if self.raw_text_tag:
                self.fragments.append(data)

    parser = MarkupContextParser()
    parser.feed(body)
    findings = []
    parsed = urlsplit(url)
    for name, value in parse_qsl(parsed.query, keep_blank_values=False)[:20]:
        if not value or not any(char in value for char in "<>\"'"):
            continue
        if any(value in fragment for fragment in parser.fragments) and unescape(value) == value:
            findings.append(_finding(
                "Potentially unsafe URL parameter reflection",
                "Injection",
                "low",
                "low",
                f"Query parameter {name[:80]!r} appeared unescaped in parsed HTML markup. "
                "No test payload was sent; manual browser-context verification is required.",
                "Encode untrusted values for their output context and use safe templating APIs.",
                url,
            ))
    return findings


def analyze_database_errors(url: str, body: str) -> list[dict]:
    for pattern in SQL_ERROR_PATTERNS:
        match = pattern.search(body)
        if match:
            sample = body[max(0, match.start() - 80):match.end() + 120].replace("\n", " ")
            return [_finding(
                "Database error details exposed",
                "Security Misconfiguration",
                "medium",
                "medium",
                f"A database-specific error signature appeared in the HTTP response: {sample[:300]}",
                "Return a generic client error and keep database diagnostics in access-controlled server logs. "
                "This observation alone does not establish SQL injection.",
                url,
            )]
    return []


def analyze_session_cookie_security(cookie_headers: list[str], url: str) -> list[dict]:
    findings = []
    for cookie in cookie_headers:
        parts = cookie.split(";")
        name = parts[0].partition("=")[0].strip()
        if not SENSITIVE_COOKIE_NAME.search(name):
            continue
        attributes = {part.partition("=")[0].strip().lower() for part in parts[1:]}
        missing = []
        if "secure" not in attributes:
            missing.append("Secure")
        if "httponly" not in attributes:
            missing.append("HttpOnly")
        if not missing:
            continue
        findings.append(_finding(
            "Potentially sensitive cookie missing security attributes",
            "Security Misconfiguration",
            "low",
            "low",
            f"A cookie with a session/authentication-like name was observed without: {', '.join(missing)}. "
            "Cookie names and values are not included; confirm whether the cookie contains sensitive data.",
            "Set Secure for cookies sent only over HTTPS and HttpOnly when client-side scripts do not need access. "
            "This is a heuristic based on the cookie name, not proof of a vulnerability.",
            url,
        ))
    return findings


def analyze_api_authentication(url: str, status_code: int, headers: dict[str, str]) -> list[dict]:
    path = urlsplit(url).path.lower()
    api_like = (
        path.startswith(("/api/", "/v1/", "/v2/", "/graphql"))
        or path.endswith(("/openapi.json", "/swagger.json"))
    )
    if not api_like or not 200 <= status_code < 300:
        return []
    challenge = headers.get("www-authenticate")
    if challenge:
        return []
    return [_finding(
        "API endpoint returned a success response without an auth challenge",
        "Identification and Authentication Failures",
        "informational",
        "low",
        f"The API-looking path returned HTTP {status_code} without a WWW-Authenticate header. "
        "Public endpoints are valid; authorization requirements cannot be inferred from this response.",
        "Confirm the endpoint is intended to be public. Enforce authentication and authorization on protected resources.",
        url,
    )]
