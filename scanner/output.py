"""Output formatting.

Renders scan results as either a human-readable table or JSON. JSON output
is convenient for piping into other tooling.
"""

from __future__ import annotations

import json
from typing import Iterable, List

from scanner.core import PortState, ScanResult


def to_dicts(host: str, results: Iterable[ScanResult]) -> dict:
    """Build a serialisable summary of a scan."""
    items = sorted(results, key=lambda r: r.port)
    return {
        "host": host,
        "open_count": sum(1 for r in items if r.is_open()),
        "results": [
            {
                "port": r.port,
                "state": r.state.value,
                "service": r.service,
                "banner": r.banner,
            }
            for r in items
        ],
    }


def format_json(host: str, results: Iterable[ScanResult], indent: int = 2) -> str:
    """Serialise results to a JSON string."""
    return json.dumps(to_dicts(host, results), indent=indent)


def format_text(host: str, results: Iterable[ScanResult], show_all: bool = False) -> str:
    """Render results as an aligned text table.

    By default only open ports are shown. Set ``show_all`` to include
    closed and filtered ports.
    """
    items: List[ScanResult] = sorted(results, key=lambda r: r.port)
    if not show_all:
        items = [r for r in items if r.state is PortState.OPEN]

    lines = [f"Scan report for {host}"]
    if not items:
        lines.append("No open ports found.")
        return "\n".join(lines)

    lines.append(f"{'PORT':<8}{'STATE':<10}{'SERVICE':<16}BANNER")
    for r in items:
        service = r.service or "-"
        banner = _one_line(r.banner) if r.banner else ""
        lines.append(f"{r.port:<8}{r.state.value:<10}{service:<16}{banner}")
    return "\n".join(lines)


def _one_line(text: str, limit: int = 60) -> str:
    flat = " ".join(text.split())
    return flat if len(flat) <= limit else flat[: limit - 3] + "..."
