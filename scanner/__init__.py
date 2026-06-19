"""Port scanner package.

Educational TCP port scanner built on the Python standard library.
"""

from scanner.core import PortState, ScanResult, parse_ports, scan
from scanner.banner import grab_banner

__all__ = [
    "PortState",
    "ScanResult",
    "parse_ports",
    "scan",
    "grab_banner",
]

__version__ = "0.1.0"
