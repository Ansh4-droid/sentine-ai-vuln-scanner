"""Wrappers for optional local security tools.

Each tool is invoked with an argument list. Missing tools are reported as
unavailable. Output is parsed into structured records and later scope-filtered.
Default Nuclei tags exclude denial-of-service, fuzzing, and intrusive checks.
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from ..config.settings import ROOT_DIR
from .base import run_command, tool_path

WORDLIST = ROOT_DIR / "tools" / "wordlists" / "common.txt"
SAFE_NUCLEI_TAGS = "misconfig,exposure,ssl,tech,headers,cors"
EXCLUDED_NUCLEI_TAGS = "dos,fuzz,intrusive,rce"


def _lines(text: str, limit: int = 200) -> list[str]:
    rows = []
    for line in text.splitlines():
        item = line.strip()
        if item:
            rows.append(item)
        if len(rows) >= limit:
            break
    return rows


def _empty(status: str, message: str) -> dict:
    return {
        "status": status,
        "message": message,
        "subdomains": [],
        "endpoints": [],
        "assets": [],
        "technologies": [],
        "findings": [],
    }


def _host_result(hostname: str, source: str) -> dict:
    return {"hostname": hostname.strip().lower().rstrip("."), "source": source}


def run_subfinder(domain: str, timeout: int) -> dict:
    binary = tool_path("subfinder", os.getenv("SUBFINDER_PATH"))
    if not binary:
        return _empty("unavailable", "Subfinder is not installed.")
    result = run_command([binary, "-d", domain, "-silent"], timeout)
    data = _empty(result.status, "Subfinder finished." if result.status == "completed" else result.stderr[:300])
    data["subdomains"] = [_host_result(line, "subfinder") for line in _lines(result.stdout)]
    return data


def run_amass(domain: str, timeout: int) -> dict:
    binary = tool_path("amass", os.getenv("AMASS_PATH"))
    if not binary:
        return _empty("unavailable", "Amass is not installed.")
    result = run_command([binary, "enum", "-passive", "-d", domain], timeout)
    data = _empty(result.status, "Amass passive enumeration finished." if result.status == "completed" else result.stderr[:300])
    hosts = []
    for line in _lines(result.stdout, 200):
        token = line.split()[0].strip().lower()
        if token:
            hosts.append(_host_result(token, "amass"))
    data["subdomains"] = hosts
    return data


def run_httpx(hosts: list[str], timeout: int) -> dict:
    binary = tool_path("httpx", os.getenv("HTTPX_PATH"))
    if not binary:
        return _empty("unavailable", "httpx is not installed.")
    if not hosts:
        return _empty("completed", "No hosts were available for httpx.")
    args = [binary, "-silent", "-json", "-timeout", "8", "-no-fallback"]
    for host in hosts[:25]:
        args.extend(["-u", host if "://" in host else f"https://{host}"])
    result = run_command(args, timeout)
    data = _empty(result.status, "httpx finished." if result.status == "completed" else result.stderr[:300])
    for line in _lines(result.stdout, 100):
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        url = str(item.get("url") or "")
        data["assets"].append(
            {
                "host": str(item.get("host") or item.get("input") or ""),
                "url": url,
                "status_code": item.get("status_code"),
                "is_live": bool(item.get("status_code")),
                "port": item.get("port"),
            }
        )
        for tech in item.get("tech") or []:
            data["technologies"].append({"name": str(tech)[:80], "version": "", "source": "httpx", "host": str(item.get("host") or "")})
    return data


def run_katana(url: str, timeout: int) -> dict:
    binary = tool_path("katana", os.getenv("KATANA_PATH"))
    if not binary:
        return _empty("unavailable", "Katana is not installed.")
    result = run_command([binary, "-u", url, "-silent", "-depth", "2", "-timeout", "8", "-js-crawl", "false"], timeout)
    data = _empty(result.status, "Katana finished." if result.status == "completed" else result.stderr[:300])
    data["endpoints"] = [{"url": line[:500], "method": "GET", "status_code": None, "source": "katana"} for line in _lines(result.stdout)]
    return data


def run_gau(domain: str, timeout: int) -> dict:
    binary = tool_path("gau", os.getenv("GAU_PATH"))
    if not binary:
        return _empty("unavailable", "GAU is not installed.")
    result = run_command([binary, "--subs", domain], timeout)
    data = _empty(result.status, "GAU finished." if result.status == "completed" else result.stderr[:300])
    data["endpoints"] = [{"url": line[:500], "method": "GET", "status_code": None, "source": "gau"} for line in _lines(result.stdout)]
    return data


def run_whatweb(url: str, timeout: int) -> dict:
    binary = tool_path("whatweb", os.getenv("WHATWEB_PATH"))
    if not binary:
        return _empty("unavailable", "WhatWeb is not installed.")
    with tempfile.TemporaryDirectory() as tmp:
        output = str(Path(tmp) / "whatweb.json")
        result = run_command([binary, f"--log-json={output}", "--quiet", url], timeout)
        data = _empty(result.status, "WhatWeb finished." if result.status == "completed" else result.stderr[:300])
        if Path(output).is_file():
            try:
                payload = json.loads(Path(output).read_text(encoding="utf-8", errors="replace") or "[]")
            except json.JSONDecodeError:
                payload = []
            rows = payload if isinstance(payload, list) else [payload]
            for row in rows:
                plugins = row.get("plugins") if isinstance(row, dict) else None
                if isinstance(plugins, dict):
                    for name in list(plugins)[:30]:
                        data["technologies"].append({"name": str(name)[:80], "version": "", "source": "whatweb", "host": ""})
        return data


def run_feroxbuster(url: str, timeout: int) -> dict:
    binary = tool_path("feroxbuster", os.getenv("FEROXBUSTER_PATH"))
    if not binary:
        return _empty("unavailable", "Feroxbuster is not installed.")
    if not WORDLIST.is_file():
        return _empty("failed", "The built-in wordlist is missing.")
    result = run_command(
        [
            binary,
            "-u",
            url,
            "-w",
            str(WORDLIST),
            "--depth",
            "1",
            "--rate-limit",
            "2",
            "--timeout",
            "5",
            "--silent",
            "--json",
            "--dont-extract-links",
            "--no-recursion",
        ],
        timeout,
    )
    data = _empty(result.status, "Feroxbuster finished." if result.status == "completed" else result.stderr[:300])
    for line in _lines(result.stdout, 50):
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        found = str(item.get("url") or "")
        if found:
            data["endpoints"].append(
                {"url": found[:500], "method": "GET", "status_code": item.get("status"), "source": "feroxbuster"}
            )
    return data


def parse_nuclei_line(line: str) -> dict | None:
    try:
        item = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(item, dict):
        return None
    info = item.get("info") if isinstance(item.get("info"), dict) else {}
    name = str(info.get("name") or item.get("template-id") or "").strip()
    matched = str(item.get("matched-at") or item.get("host") or "").strip()
    if not name or not matched:
        return None
    severity = str(info.get("severity") or "info").lower()
    if severity == "info":
        severity = "informational"
    if severity not in {"critical", "high", "medium", "low", "informational"}:
        severity = "informational"
    description = str(info.get("description") or "Reported by a Nuclei template. This tool output has not been manually confirmed.")
    evidence = str(item.get("matcher-name") or item.get("template-id") or name)
    return {
        "title": name[:200],
        "description": f"Nuclei template output. Not manually confirmed. {description}"[:2000],
        "severity": severity,
        "cvss": None,
        "affected_url": matched[:500],
        "detection_tool": "nuclei",
        "confidence": "medium",
        "evidence": evidence[:1000],
        "remediation": "Review the matched URL and template evidence, then apply the vendor or framework remediation for this issue.",
    }


def run_nuclei(url: str, timeout: int, api: bool = False) -> dict:
    binary = tool_path("nuclei", os.getenv("NUCLEI_PATH"))
    if not binary:
        return _empty("unavailable", "Nuclei is not installed.")
    tags = "api,misconfig,headers,cors" if api else SAFE_NUCLEI_TAGS
    result = run_command(
        [
            binary,
            "-u",
            url,
            "-jsonl",
            "-silent",
            "-disable-update-check",
            "-no-interactsh",
            "-rate-limit",
            "10",
            "-timeout",
            "8",
            "-concurrency",
            "5",
            "-tags",
            tags,
            "-exclude-tags",
            EXCLUDED_NUCLEI_TAGS,
        ],
        timeout,
    )
    data = _empty(result.status, "Nuclei finished." if result.status == "completed" else (result.stderr[:300] or "Nuclei finished with warnings."))
    if result.status == "timeout":
        data["message"] = "Nuclei timed out. Partial output was kept when it could be parsed."
    for line in _lines(result.stdout, 100):
        finding = parse_nuclei_line(line)
        if finding:
            data["findings"].append(finding)
    if result.returncode not in (0, None) and data["findings"]:
        data["status"] = "completed"
    return data


def parse_zap_report(payload: dict) -> list[dict]:
    findings = []
    sites = payload.get("site") if isinstance(payload, dict) else None
    if not isinstance(sites, list):
        return findings
    for site in sites:
        alerts = site.get("alerts") if isinstance(site, dict) else None
        if not isinstance(alerts, list):
            continue
        for alert in alerts:
            if not isinstance(alert, dict):
                continue
            name = str(alert.get("name") or "").strip()
            if not name:
                continue
            risk = str(alert.get("riskdesc") or alert.get("risk") or "Informational")
            severity = "informational"
            for level in ("critical", "high", "medium", "low"):
                if level in risk.lower():
                    severity = level
                    break
            instances = alert.get("instances") if isinstance(alert.get("instances"), list) else [{}]
            instance = instances[0] if instances else {}
            url = str(instance.get("uri") or site.get("@name") or "")
            evidence = str(instance.get("evidence") or alert.get("desc") or "")
            solution = str(alert.get("solution") or "Apply the configuration change recommended by the scanner alert.")
            findings.append(
                {
                    "title": name[:200],
                    "description": "OWASP ZAP baseline reported this alert. It has not been manually confirmed.",
                    "severity": severity,
                    "cvss": None,
                    "affected_url": url[:500],
                    "detection_tool": "zap",
                    "confidence": "medium",
                    "evidence": evidence[:1000],
                    "remediation": solution[:1500],
                }
            )
    return findings


def run_zap(url: str, timeout: int) -> dict:
    script = os.getenv("ZAP_BASELINE_PY", "")
    binary = tool_path("zap-baseline.py", script or None)
    if not binary:
        return _empty("unavailable", "OWASP ZAP baseline script is not installed. Set ZAP_BASELINE_PY to zap-baseline.py.")
    with tempfile.TemporaryDirectory() as tmp:
        report = str(Path(tmp) / "zap.json")
        result = run_command(["python", binary, "-t", url, "-J", report, "-m", "2", "-I"], min(timeout, 180))
        data = _empty(result.status, "ZAP baseline finished." if result.status == "completed" else result.stderr[:300])
        if Path(report).is_file():
            try:
                payload = json.loads(Path(report).read_text(encoding="utf-8", errors="replace") or "{}")
            except json.JSONDecodeError:
                payload = {}
            data["findings"] = parse_zap_report(payload)
            if data["findings"]:
                data["status"] = "completed"
        return data


RUNNERS = {
    "subfinder": "domain",
    "amass": "domain",
    "httpx": "hosts",
    "katana": "url",
    "gau": "domain",
    "whatweb": "url",
    "feroxbuster": "url",
    "nuclei": "url",
    "zap": "url",
}


def run_external(tool: str, domain: str, url: str, hosts: list[str], timeout: int, api: bool = False) -> dict:
    if tool == "subfinder":
        return run_subfinder(domain, timeout)
    if tool == "amass":
        return run_amass(domain, timeout)
    if tool == "httpx":
        return run_httpx(hosts, timeout)
    if tool == "katana":
        return run_katana(url, timeout)
    if tool == "gau":
        return run_gau(domain, timeout)
    if tool == "whatweb":
        return run_whatweb(url, timeout)
    if tool == "feroxbuster":
        return run_feroxbuster(url, timeout)
    if tool == "nuclei":
        return run_nuclei(url, timeout, api=api)
    if tool == "zap":
        return run_zap(url, timeout)
    return _empty("failed", "This tool is not available.")
