"""Banner grabbing.

Reads any service banner that an open TCP socket presents. Many text
protocols (FTP, SSH, SMTP) send a greeting on connect, so a passive read is
usually enough. For services that wait for the client to speak first, a probe
is sent before reading. The probe is chosen from the port number so HTTP-like
services get an HTTP request rather than a meaningless ``\\r\\n``.
"""

from __future__ import annotations

import socket
from typing import Optional

_MAX_BANNER_BYTES = 1024
_GENERIC_PROBE = b"\r\n"
_HTTP_PROBE = b"GET / HTTP/1.0\r\nHost: scan\r\n\r\n"

# Ports where an HTTP request elicits a useful response banner.
_HTTP_PORTS = frozenset({80, 8080, 8000, 8888})


def _probe_for_port(port: Optional[int]) -> bytes:
    """Pick a client probe based on the port's likely protocol."""
    if port in _HTTP_PORTS:
        return _HTTP_PROBE
    return _GENERIC_PROBE


def grab_banner(
    sock: socket.socket,
    timeout: float = 1.0,
    port: Optional[int] = None,
) -> Optional[str]:
    """Attempt to read a banner from an already-connected socket.

    Returns the decoded, stripped banner text, or ``None`` if nothing was
    received. Never raises: banner grabbing is best-effort and must not abort
    an otherwise successful scan. ``port`` selects a protocol-aware probe for
    services that stay silent until the client speaks.
    """
    try:
        sock.settimeout(timeout)
    except OSError:
        return None
    data = _safe_recv(sock)
    if not data:
        # Some services stay silent until the client sends something.
        try:
            sock.sendall(_probe_for_port(port))
        except OSError:
            return None
        data = _safe_recv(sock)

    if not data:
        return None

    text = data.decode("utf-8", errors="replace").strip()
    return text or None


def _safe_recv(sock: socket.socket) -> bytes:
    try:
        return sock.recv(_MAX_BANNER_BYTES)
    except (socket.timeout, TimeoutError, OSError):
        return b""
