"""Output formatting.

Renders a :class:`~scanner.core.ScanSummary` as either a human-readable set of
per-host tables or a single JSON document. JSON output is convenient for
piping into other tooling.
"""

from __future__ import annotations

import json
from typing import List

from scanner.core import HostReport, PortState, ScanResult, ScanSummary


def _result_dict(r: ScanResult) -> dict:
    return {
        "port": r.port,
        "state": r.state.value,
        "service": r.service,
        "banner": r.banner,
    }


def to_dict(summary: ScanSummary) -> dict:
    """Build a serialisable summary of a scan."""
    return {
        "ports_scanned": summary.ports_scanned,
        "hosts_scanned": summary.hosts_scanned,
        "duration": round(summary.duration, 3),
        "hosts": [
            {
                "host": report.host,
                "resolved": report.resolved,
                "error": report.error,
                "open_count": report.open_count(),
                "results": [
                    _result_dict(r)
                    for r in sorted(report.results, key=lambda r: r.port)
                ],
            }
            for report in summary.reports
        ],
    }


def format_json(summary: ScanSummary, indent: int = 2) -> str:
    """Serialise a scan summary to a JSON string."""
    return json.dumps(to_dict(summary), indent=indent)


def format_text(summary: ScanSummary, show_all: bool = False) -> str:
    """Render a scan summary as one aligned table per host.

    By default only open ports are shown. Set ``show_all`` to include closed
    and filtered ports. A footer reports totals and elapsed time.
    """
    blocks: List[str] = []
    for report in summary.reports:
        blocks.append(_format_host(report, show_all))

    footer = (
        f"Scanned {summary.ports_scanned} ports across "
        f"{summary.hosts_scanned} host{'s' if summary.hosts_scanned != 1 else ''} "
        f"in {summary.duration:.2f}s"
    )
    blocks.append(footer)
    return "\n\n".join(blocks)


def _format_host(report: HostReport, show_all: bool) -> str:
    if report.resolved and report.resolved != report.host:
        header = f"Scan report for {report.host} ({report.resolved})"
    else:
        header = f"Scan report for {report.host}"

    if report.error:
        return f"{header}\nerror: {report.error}"

    items = sorted(report.results, key=lambda r: r.port)
    if not show_all:
        items = [r for r in items if r.state is PortState.OPEN]

    lines = [header]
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
