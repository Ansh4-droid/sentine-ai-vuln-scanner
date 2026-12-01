from __future__ import annotations

import asyncio
import socket
import ssl

from scanner.security_checks import _finding


def _inspect_tls(host: str, port: int, timeout: float) -> dict | None:
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as connection:
                version = connection.version() or "unknown"
                if version in {"TLSv1", "TLSv1.1", "SSLv3"}:
                    return _finding(
                        "Outdated TLS protocol negotiated",
                        "Cryptographic Failures",
                        "medium",
                        "high",
                        f"The TLS handshake negotiated {version}.",
                        "Disable obsolete SSL/TLS protocols and require TLS 1.2 or newer.",
                        f"https://{host}:{port}/",
                    )
                return None
    except ssl.SSLCertVerificationError as exc:
        reason = (exc.verify_message or exc.__class__.__name__)[:250]
        return _finding(
            "TLS certificate validation failed",
            "Cryptographic Failures",
            "medium",
            "high",
            f"The certificate could not be validated for {host}: {reason}",
            "Install a currently valid certificate issued for this hostname by a trusted CA.",
            f"https://{host}:{port}/",
        )
    except (ssl.SSLError, OSError, socket.timeout) as exc:
        return _finding(
            "TLS handshake could not be validated",
            "Cryptographic Failures",
            "informational",
            "low",
            f"A TLS handshake could not be completed: {exc.__class__.__name__}.",
            "Manually verify TLS availability and configuration for this authorized target.",
            f"https://{host}:{port}/",
        )


async def inspect_tls(host: str, port: int, timeout: float = 5) -> list[dict]:
    result = await asyncio.to_thread(_inspect_tls, host, port, timeout)
    return [result] if result else []
