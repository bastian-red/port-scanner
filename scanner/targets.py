"""Target expansion.

Turns a list of host specifications into a flat list of host strings. A
specification is either a single hostname/IP (passed through untouched) or a
CIDR block such as ``192.168.1.0/24`` (expanded to its usable host addresses
via the standard-library ``ipaddress`` module).
"""

from __future__ import annotations

import ipaddress
from typing import Iterable, List

# Guard against accidentally expanding a huge block (e.g. a /16 = 65k hosts).
MAX_HOSTS = 4096


def expand_targets(specs: Iterable[str]) -> List[str]:
    """Expand host specifications into a de-duplicated list of host strings.

    CIDR specs (those containing ``/``) are expanded to their usable host
    addresses; everything else is treated as a single hostname or IP literal
    and passed through. Order is preserved and duplicates are dropped.

    Raises ``ValueError`` for malformed CIDR input or if expansion would
    exceed ``MAX_HOSTS``.
    """
    hosts: List[str] = []
    seen: set[str] = set()

    def add(host: str) -> None:
        if host not in seen:
            seen.add(host)
            hosts.append(host)
        if len(hosts) > MAX_HOSTS:
            raise ValueError(
                f"target expansion exceeds {MAX_HOSTS} hosts; narrow the range"
            )

    for spec in specs:
        spec = spec.strip()
        if not spec:
            continue
        if "/" in spec:
            try:
                network = ipaddress.ip_network(spec, strict=False)
            except ValueError as exc:
                raise ValueError(f"invalid CIDR '{spec}': {exc}") from None
            for address in network.hosts():
                add(str(address))
        else:
            add(spec)

    if not hosts:
        raise ValueError("no valid targets found")
    return hosts
