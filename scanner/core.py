"""Core scanning logic.

Implements a concurrent TCP connect scan using only the standard library
(``socket`` and ``concurrent.futures``). A TCP connect scan completes the
full three-way handshake, so it requires no special privileges, unlike a
raw-socket SYN scan.

Resolution goes through ``socket.getaddrinfo``, so both IPv4 and IPv6 targets
are supported transparently.
"""

from __future__ import annotations

import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Iterable, Iterator, List, Optional

from scanner.banner import grab_banner

# Called once per probed port (open or not) so callers can render progress.
ProgressCallback = Callable[[], None]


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


@dataclass
class ResolvedTarget:
    """A host resolved to a concrete address family and address.

    ``label`` is the original host string, kept for reporting. ``family`` is
    ``socket.AF_INET`` or ``socket.AF_INET6`` and ``address`` is the numeric
    address used for the connection.
    """

    label: str
    family: int
    address: str


@dataclass
class HostReport:
    """All results for a single host, or the error that prevented scanning."""

    host: str
    resolved: Optional[str]
    results: List[ScanResult] = field(default_factory=list)
    error: Optional[str] = None

    def open_count(self) -> int:
        return sum(1 for r in self.results if r.is_open())


@dataclass
class ScanSummary:
    """Aggregate outcome of scanning one or more hosts."""

    reports: List[HostReport]
    ports_scanned: int
    hosts_scanned: int
    duration: float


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


def resolve_target(host: str) -> ResolvedTarget:
    """Resolve ``host`` to an address family and numeric address.

    Uses ``getaddrinfo`` so hostnames, IPv4 and IPv6 literals all work. The
    first returned address is used. Raises ``ValueError`` if the host cannot
    be resolved.
    """
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"could not resolve host '{host}': {exc}") from exc
    if not infos:
        raise ValueError(f"could not resolve host '{host}': no addresses")

    family, _, _, _, sockaddr = infos[0]
    # sockaddr[0] is the address string for both AF_INET and AF_INET6.
    return ResolvedTarget(label=host, family=family, address=str(sockaddr[0]))


def scan_port(target: ResolvedTarget, port: int, config: ScanConfig) -> ScanResult:
    """Probe a single TCP port on ``target``.

    A successful ``connect`` marks the port open. ``ConnectionRefusedError``
    means the host actively rejected the probe (closed). A timeout means no
    response, which is reported as filtered.
    """
    sock = socket.socket(target.family, socket.SOCK_STREAM)
    sock.settimeout(config.timeout)
    try:
        sock.connect((target.address, port))
    except ConnectionRefusedError:
        return ScanResult(port=port, state=PortState.CLOSED)
    except (socket.timeout, TimeoutError):
        return ScanResult(port=port, state=PortState.FILTERED)
    except OSError:
        return ScanResult(port=port, state=PortState.FILTERED)
    else:
        banner = (
            grab_banner(sock, config.timeout, port=port)
            if config.grab_banners
            else None
        )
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
    on_progress: Optional[ProgressCallback] = None,
) -> Iterator[ScanResult]:
    """Scan ``ports`` on a single ``host`` concurrently.

    Resolves the hostname once up front so a resolution failure is reported
    before any probing begins. Yields ``ScanResult`` objects as workers
    finish, so callers can stream output instead of waiting for the whole
    scan. ``on_progress`` is invoked once per completed port.
    """
    config = config or ScanConfig()
    port_list = list(ports)
    if not port_list:
        return

    target = resolve_target(host)
    yield from _scan_resolved(target, port_list, config, on_progress)


def _scan_resolved(
    target: ResolvedTarget,
    port_list: List[int],
    config: ScanConfig,
    on_progress: Optional[ProgressCallback],
) -> Iterator[ScanResult]:
    """Run the concurrent probe loop against an already-resolved target."""
    worker_count = max(1, min(config.workers, len(port_list)))
    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        futures = {
            executor.submit(scan_port, target, port, config): port
            for port in port_list
        }
        for future in as_completed(futures):
            result = future.result()
            if on_progress is not None:
                on_progress()
            yield result


def scan_many(
    hosts: Iterable[str],
    ports: Iterable[int],
    config: Optional[ScanConfig] = None,
    on_progress: Optional[ProgressCallback] = None,
) -> ScanSummary:
    """Scan ``ports`` across several ``hosts`` sequentially.

    Each host gets its own thread pool. A host that fails to resolve is
    recorded in its ``HostReport.error`` and does not abort the remaining
    hosts. The whole run is timed and reported in ``ScanSummary.duration``.
    """
    config = config or ScanConfig()
    host_list = list(hosts)
    port_list = list(ports)

    reports: List[HostReport] = []
    started = time.perf_counter()
    for host in host_list:
        try:
            target = resolve_target(host)
        except ValueError as exc:
            # Resolution failed; record it and keep scanning the rest. Still
            # advance progress for this host's would-be ports so totals match.
            if on_progress is not None:
                for _ in port_list:
                    on_progress()
            reports.append(HostReport(host=host, resolved=None, error=str(exc)))
            continue

        results = list(_scan_resolved(target, port_list, config, on_progress))
        reports.append(
            HostReport(host=host, resolved=target.address, results=results)
        )

    duration = time.perf_counter() - started
    return ScanSummary(
        reports=reports,
        ports_scanned=len(host_list) * len(port_list),
        hosts_scanned=len(host_list),
        duration=duration,
    )
