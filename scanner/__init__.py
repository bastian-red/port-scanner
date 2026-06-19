"""Port scanner package.

Educational TCP port scanner built on the Python standard library. Supports
IPv4 and IPv6 targets, CIDR expansion, concurrent scanning, optional banner
grabbing, and text or JSON output.
"""

from scanner.banner import grab_banner
from scanner.core import (
    HostReport,
    PortState,
    ResolvedTarget,
    ScanConfig,
    ScanResult,
    ScanSummary,
    parse_ports,
    resolve_service,
    resolve_target,
    scan,
    scan_many,
    scan_port,
)
from scanner.targets import expand_targets

__all__ = [
    "HostReport",
    "PortState",
    "ResolvedTarget",
    "ScanConfig",
    "ScanResult",
    "ScanSummary",
    "expand_targets",
    "grab_banner",
    "parse_ports",
    "resolve_service",
    "resolve_target",
    "scan",
    "scan_many",
    "scan_port",
]

__version__ = "0.2.0"
