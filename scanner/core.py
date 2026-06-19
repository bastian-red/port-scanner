"""Core scanning logic.

Implements a concurrent TCP connect scan using only the standard library
(``socket`` and ``concurrent.futures``). A TCP connect scan completes the
full three-way handshake, so it requires no special privileges, unlike a
raw-socket SYN scan.
"""

from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from enum import Enum
from typing import Iterable, Iterator, List, Optional

from scanner.banner import grab_banner


class PortState(str, Enum):
    """Result of probing a single port."""

    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"


@dataclass
class ScanResult:
    """Outcome of scanning one port on the target host."""

    port: int
    state: PortState
    service: Optional[str] = None
    banner: Optional[str] = None

    def is_open(self) -> bool:
        return self.state is PortState.OPEN


@dataclass
class ScanConfig:
    """Tunable parameters for a scan run."""

    timeout: float = 1.0
    workers: int = 100
    grab_banners: bool = False


def parse_ports(spec: str) -> List[int]:
    """Parse a port specification into a sorted list of unique ports.

    Accepts comma-separated single ports and inclusive ranges, for example
    ``"22,80,443"``, ``"1-1024"`` or ``"1-100,443,8080"``.

    Raises ``ValueError`` for malformed input or out-of-range ports.
    """
    if not spec or not spec.strip():
        raise ValueError("port specification is empty")

    ports: set[int] = set()
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            start_str, sep, end_str = chunk.partition("-")
            start, end = _parse_port(start_str), _parse_port(end_str)
            if start > end:
                raise ValueError(f"invalid range '{chunk}': start exceeds end")
            ports.update(range(start, end + 1))
        else:
            ports.add(_parse_port(chunk))

    if not ports:
        raise ValueError("no valid ports found in specification")
    return sorted(ports)


def _parse_port(value: str) -> int:
    value = value.strip()
    try:
        port = int(value)
    except ValueError:
        raise ValueError(f"'{value}' is not a valid port number") from None
    if not 1 <= port <= 65535:
        raise ValueError(f"port {port} is out of range (1-65535)")
    return port


def resolve_service(port: int) -> Optional[str]:
    """Map a port to its IANA service name, if known (TCP)."""
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return None


def scan_port(host: str, port: int, config: ScanConfig) -> ScanResult:
    """Probe a single TCP port on ``host``.

    A successful ``connect`` marks the port open. ``ConnectionRefusedError``
    means the host actively rejected the probe (closed). A timeout means no
    response, which is reported as filtered.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(config.timeout)
    try:
        sock.connect((host, port))
    except ConnectionRefusedError:
        return ScanResult(port=port, state=PortState.CLOSED)
    except (socket.timeout, TimeoutError):
        return ScanResult(port=port, state=PortState.FILTERED)
    except OSError:
        return ScanResult(port=port, state=PortState.FILTERED)
    else:
        banner = grab_banner(sock, config.timeout) if config.grab_banners else None
        return ScanResult(
            port=port,
            state=PortState.OPEN,
            service=resolve_service(port),
            banner=banner,
        )
    finally:
        sock.close()


def scan(
    host: str,
    ports: Iterable[int],
    config: Optional[ScanConfig] = None,
) -> Iterator[ScanResult]:
    """Scan ``ports`` on ``host`` concurrently.

    Resolves the hostname once up front so a DNS failure is reported before
    any probing begins. Yields ``ScanResult`` objects as workers finish, so
    callers can stream output instead of waiting for the whole scan.
    """
    config = config or ScanConfig()
    port_list = list(ports)
    if not port_list:
        return

    try:
        resolved = socket.gethostbyname(host)
    except socket.gaierror as exc:
        raise ValueError(f"could not resolve host '{host}': {exc}") from exc

    worker_count = max(1, min(config.workers, len(port_list)))
    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        futures = {
            executor.submit(scan_port, resolved, port, config): port
            for port in port_list
        }
        for future in as_completed(futures):
            yield future.result()
