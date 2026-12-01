"""OWASP Top 10 catalogs and keyword mapping. Web and API lists stay separate."""

from __future__ import annotations

WEB_TOP10 = [
    {"id": "A01:2021", "name": "Broken Access Control", "summary": "Access rules fail to keep users inside the actions and records they are allowed to use."},
    {"id": "A02:2021", "name": "Cryptographic Failures", "summary": "Data is exposed in transit or at rest because encryption or hashing is missing or weak."},
    {"id": "A03:2021", "name": "Injection", "summary": "Untrusted input is interpreted as a query, command, or template by a downstream interpreter."},
    {"id": "A04:2021", "name": "Insecure Design", "summary": "A missing or weak control is a design problem, not only an implementation bug."},
    {"id": "A05:2021", "name": "Security Misconfiguration", "summary": "Headers, defaults, open cloud storage, or verbose errors leave the app weaker than intended."},
    {"id": "A06:2021", "name": "Vulnerable and Outdated Components", "summary": "A library, service, or platform version has a known security fix that is not applied."},
    {"id": "A07:2021", "name": "Identification and Authentication Failures", "summary": "Sign-in, session, or credential handling can be abused."},
    {"id": "A08:2021", "name": "Software and Data Integrity Failures", "summary": "Code or data is accepted without checking that it came from a trusted source."},
    {"id": "A09:2021", "name": "Security Logging and Monitoring Failures", "summary": "Important security events are not recorded or reviewed."},
    {"id": "A10:2021", "name": "Server-Side Request Forgery", "summary": "The server can be induced to request an unintended location."},
]

API_TOP10 = [
    {"id": "API1:2023", "name": "Broken Object Level Authorization", "summary": "An object identifier is accepted without checking that this caller may access that object."},
    {"id": "API2:2023", "name": "Broken Authentication", "summary": "Authentication for the API is missing, weak, or inconsistently applied."},
    {"id": "API3:2023", "name": "Broken Object Property Level Authorization", "summary": "The API exposes or accepts object fields the caller should not see or change."},
    {"id": "API4:2023", "name": "Unrestricted Resource Consumption", "summary": "The API does not limit work, rate, or payload size."},
    {"id": "API5:2023", "name": "Broken Function Level Authorization", "summary": "Administrative or privileged functions are exposed to the wrong callers."},
    {"id": "API6:2023", "name": "Unrestricted Access to Sensitive Business Flows", "summary": "A sensitive workflow can be automated without the controls the business expects."},
    {"id": "API7:2023", "name": "Server Side Request Forgery", "summary": "The API fetches a URL supplied or influenced by a caller."},
    {"id": "API8:2023", "name": "Security Misconfiguration", "summary": "API headers, CORS, methods, or error handling are left in an unsafe configuration."},
    {"id": "API9:2023", "name": "Improper Inventory Management", "summary": "Old, undocumented, or non-production API hosts remain exposed."},
    {"id": "API10:2023", "name": "Unsafe Consumption of APIs", "summary": "The API trusts data from another service without validation."},
]

# Order matters: more specific phrases are checked first.
_RULES = [
    (("sql injection", "sqli"), ("A03:2021", "Injection"), ("API8:2023", "Security Misconfiguration")),
    (("cross-site scripting", "xss"), ("A03:2021", "Injection"), ("API8:2023", "Security Misconfiguration")),
    (("ssrf", "server-side request"), ("A10:2021", "Server-Side Request Forgery"), ("API7:2023", "Server Side Request Forgery")),
    (("path traversal", "directory traversal"), ("A01:2021", "Broken Access Control"), ("API1:2023", "Broken Object Level Authorization")),
    (("cors",), ("A05:2021", "Security Misconfiguration"), ("API8:2023", "Security Misconfiguration")),
    (("content-security-policy", "x-frame-options", "security header", "clickjacking", "misconfiguration"), ("A05:2021", "Security Misconfiguration"), ("API8:2023", "Security Misconfiguration")),
    (("hsts", "tls", "ssl", "cleartext", "cryptographic"), ("A02:2021", "Cryptographic Failures"), ("API8:2023", "Security Misconfiguration")),
    (("cookie", "session", "authentication", "httponly"), ("A07:2021", "Identification and Authentication Failures"), ("API2:2023", "Broken Authentication")),
    (("outdated", "vulnerable component", "cve-"), ("A06:2021", "Vulnerable and Outdated Components"), ("API8:2023", "Security Misconfiguration")),
    (("access control", "idor", "authorization"), ("A01:2021", "Broken Access Control"), ("API1:2023", "Broken Object Level Authorization")),
    (("sensitive data", "information disclosure", "server header"), ("A05:2021", "Security Misconfiguration"), ("API8:2023", "Security Misconfiguration")),
    (("api",), ("A05:2021", "Security Misconfiguration"), ("API8:2023", "Security Misconfiguration")),
]


def classify(title: str, description: str = "", tool: str = "") -> tuple[str, str]:
    text = f"{title} {description} {tool}".lower()
    for keys, web, api in _RULES:
        if any(key in text for key in keys):
            return f"{web[0]} {web[1]}", f"{api[0]} {api[1]}"
    return "A05:2021 Security Misconfiguration", "API8:2023 Security Misconfiguration"


def catalog() -> dict:
    return {"web": WEB_TOP10, "api": API_TOP10}
