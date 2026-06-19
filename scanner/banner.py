"""Banner grabbing.

Reads any service banner that an open TCP socket presents. Many text
protocols (FTP, SSH, SMTP) send a greeting on connect, so a passive read is
usually enough. For services that wait for the client to speak first, a
small generic probe is sent before reading.
"""

from __future__ import annotations

import socket
from typing import Optional

_MAX_BANNER_BYTES = 1024
_GENERIC_PROBE = b"\r\n"


def grab_banner(sock: socket.socket, timeout: float = 1.0) -> Optional[str]:
    """Attempt to read a banner from an already-connected socket.

    Returns the decoded, stripped banner text, or ``None`` if nothing was
    received. Never raises: banner grabbing is best-effort and must not
    abort an otherwise successful scan.
    """
    sock.settimeout(timeout)
    data = _safe_recv(sock)
    if not data:
        # Some services stay silent until the client sends something.
        try:
            sock.sendall(_GENERIC_PROBE)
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
