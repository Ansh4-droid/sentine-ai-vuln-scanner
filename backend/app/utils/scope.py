"""Target scope, SSRF, and hostname checks.

Every network action must pass through these helpers. Raw IP targets are
rejected except for an explicit local-lab loopback target.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import urlsplit

HOST_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")
LOCAL_HOSTS = {"localhost", "127.0.0.1"}


class ScopeError(ValueError):
    """Raised when a host or URL is outside the authorized scope."""


def normalize_host(value: str) -> str:
    host = (value or "").strip().lower().rstrip(".")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return host


def valid_domain(host: str, allow_local: bool = False) -> bool:
    host = normalize_host(host)
    if allow_local and host in LOCAL_HOSTS:
        return True
    if host in LOCAL_HOSTS or not host:
        return False
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        pass
    return bool(HOST_RE.match(host))


def under_root(host: str, root: str) -> bool:
    host = normalize_host(host)
    root = normalize_host(root)
    return host == root or host.endswith("." + root)


def host_matches(host: str, rule: str) -> bool:
    host = normalize_host(host)
    rule = normalize_host(rule)
    return host == rule or host.endswith("." + rule)


def host_in_scope(host: str, root: str, includes: list[str], excludes: list[str]) -> bool:
    """A host is in scope only when it belongs to the authorized apex domain."""
    host = normalize_host(host)
    root = normalize_host(root)
    if not under_root(host, root):
        return False
    if any(host_matches(host, item) for item in excludes):
        return False
    specifics = [normalize_host(item) for item in includes if normalize_host(item) not in {"", root}]
    if not specifics:
        return True
    return host == root or any(host_matches(host, item) for item in specifics)


def ip_blocked(ip_text: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_text)
    except ValueError:
        return True
    return bool(
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def assert_resolves_safely(host: str, local_lab: bool) -> set[str]:
    host = normalize_host(host)
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise ScopeError("The domain did not resolve.") from exc
    ips = {item[4][0].split("%")[0] for item in infos}
    if not ips:
        raise ScopeError("The domain did not resolve.")
    for ip in ips:
        if not ip_blocked(ip):
            continue
        loopback_ok = local_lab and host in LOCAL_HOSTS and ipaddress.ip_address(ip).is_loopback
        if not loopback_ok:
            raise ScopeError("The domain resolves to an address that is outside the allowed scan range.")
    return ips


def parse_http_url(url: str) -> tuple[str, str, int | None]:
    parts = urlsplit((url or "").strip())
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise ScopeError("Only http and https URLs can be scanned.")
    if parts.username or parts.password:
        raise ScopeError("URLs with credentials are not allowed.")
    host = normalize_host(parts.hostname)
    if parts.port is not None and not (1 <= parts.port <= 65535):
        raise ScopeError("The port is invalid.")
    return host, parts.scheme, parts.port


def assert_url_in_scope(url: str, root: str, includes: list[str], excludes: list[str], local_lab: bool) -> str:
    host, scheme, port = parse_http_url(url)
    if not host_in_scope(host, root, includes, excludes):
        raise ScopeError("The URL is outside the authorized target scope.")
    if not valid_domain(host, allow_local=local_lab):
        raise ScopeError("The URL host is not an allowed domain.")
    assert_resolves_safely(host, local_lab)
    port_text = f":{port}" if port else ""
    path = urlsplit(url)
    rest = path.path or "/"
    if path.query:
        rest = f"{rest}?{path.query}"
    return f"{scheme}://{host}{port_text}{rest}"


def build_base_url(domain: str, use_https: bool, port: int | None) -> str:
    scheme = "https" if use_https else "http"
    port_text = f":{port}" if port else ""
    return f"{scheme}://{normalize_host(domain)}{port_text}/"
