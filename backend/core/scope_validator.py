from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit


class ScopeError(ValueError):
    pass


def validate_public_target(url: str, allow_local: bool = False) -> tuple[str, str, int]:
    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except ValueError as exc:
        raise ScopeError("Target URL is malformed.") from exc
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise ScopeError("Target must be an http or https URL.")
    if parts.username or parts.password:
        raise ScopeError("URLs containing credentials are not allowed.")
    host = parts.hostname.lower().rstrip(".")
    port = port or (443 if parts.scheme == "https" else 80)
    if host in {"localhost", "127.0.0.1", "::1"}:
        if not allow_local:
            raise ScopeError("Loopback targets require local lab mode.")
        return host, parts.scheme, port
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ScopeError("IP address targets are not accepted; use an authorized hostname.")
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise ScopeError("Target hostname could not be resolved.") from exc
    if not infos:
        raise ScopeError("Target hostname did not resolve.")
    for info in infos:
        address = info[4][0].split("%")[0]
        try:
            ip = ipaddress.ip_address(address)
        except ValueError as exc:
            raise ScopeError("Target resolved to an invalid address.") from exc
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
            raise ScopeError("Target resolves to a private or reserved address.")
    return host, parts.scheme, port


def same_origin(url: str, origin: tuple[str, str, int]) -> bool:
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return False
    if parts.username or parts.password:
        return False
    host = (parts.hostname or "").lower().rstrip(".")
    port = port or (443 if parts.scheme == "https" else 80)
    return (
        parts.scheme in {"http", "https"}
        and host == origin[0]
        and parts.scheme == origin[1]
        and port == origin[2]
    )
