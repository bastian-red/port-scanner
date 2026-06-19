"""Command-line interface for the port scanner.

Examples:
    port-scanner scanme.example.com -p 1-1024
    port-scanner 192.168.1.0/24 -p 22,80,443 --banner
    port-scanner ::1 10.0.0.5 -p 1-65535 --workers 500 --format json -o scan.json
"""

from __future__ import annotations

import argparse
import sys
import time
from typing import List, Optional, TextIO

from scanner.core import ScanConfig, parse_ports, scan_many
from scanner.output import format_json, format_text
from scanner.targets import expand_targets


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="port-scanner",
        description="Concurrent TCP connect port scanner (educational use).",
    )
    parser.add_argument(
        "targets",
        nargs="+",
        help="target host(s): hostname, IP, or CIDR (e.g. 192.168.1.0/24)",
    )
    parser.add_argument(
        "-p",
        "--ports",
        default="1-1024",
        help="ports to scan, e.g. '22,80,443' or '1-1024' (default: 1-1024)",
    )
    parser.add_argument(
        "-t",
        "--timeout",
        type=float,
        default=1.0,
        help="per-port connection timeout in seconds (default: 1.0)",
    )
    parser.add_argument(
        "-w",
        "--workers",
        type=int,
        default=100,
        help="maximum concurrent worker threads (default: 100)",
    )
    parser.add_argument(
        "-b",
        "--banner",
        action="store_true",
        help="attempt banner grabbing on open ports",
    )
    parser.add_argument(
        "-f",
        "--format",
        choices=("text", "json"),
        default="text",
        help="output format (default: text)",
    )
    parser.add_argument(
        "-o",
        "--output",
        help="write output to this file instead of stdout",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="in text format, also show closed and filtered ports",
    )
    parser.add_argument(
        "--no-progress",
        action="store_true",
        help="disable the live progress counter on stderr",
    )
    return parser


class _Progress:
    """Throttled ``scanned X/Y`` counter written to a stream (best-effort)."""

    def __init__(self, total: int, stream: TextIO, min_interval: float = 0.1):
        self.total = total
        self.stream = stream
        self.min_interval = min_interval
        self.done = 0
        self._last = 0.0

    def tick(self) -> None:
        self.done += 1
        now = time.monotonic()
        if self.done < self.total and now - self._last < self.min_interval:
            return
        self._last = now
        self.stream.write(f"\rscanned {self.done}/{self.total} ports")
        self.stream.flush()

    def finish(self) -> None:
        self.stream.write("\r\033[K")
        self.stream.flush()


def run(argv: List[str], stderr: Optional[TextIO] = None) -> int:
    err = stderr if stderr is not None else sys.stderr
    args = build_parser().parse_args(argv)

    try:
        ports = parse_ports(args.ports)
    except ValueError as exc:
        print(f"error: {exc}", file=err)
        return 2

    try:
        hosts = expand_targets(args.targets)
    except ValueError as exc:
        print(f"error: {exc}", file=err)
        return 2

    if args.timeout <= 0:
        print("error: timeout must be positive", file=err)
        return 2
    if args.workers < 1:
        print("error: workers must be at least 1", file=err)
        return 2

    config = ScanConfig(
        timeout=args.timeout,
        workers=args.workers,
        grab_banners=args.banner,
    )

    show_progress = not args.no_progress and err.isatty()
    progress = _Progress(len(hosts) * len(ports), err) if show_progress else None
    on_progress = progress.tick if progress else None

    try:
        summary = scan_many(hosts, ports, config, on_progress=on_progress)
    except KeyboardInterrupt:
        if progress:
            progress.finish()
        print("\nscan interrupted", file=err)
        return 130
    finally:
        if progress:
            progress.finish()

    if args.format == "json":
        rendered = format_json(summary)
    else:
        rendered = format_text(summary, show_all=args.all)

    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(rendered + "\n")
        except OSError as exc:
            print(f"error: could not write '{args.output}': {exc}", file=err)
            return 1
        print(f"results written to {args.output}", file=err)
    else:
        print(rendered)

    # Non-zero exit only if every target failed to resolve.
    if summary.reports and all(r.error for r in summary.reports):
        return 1
    return 0


def main() -> None:
    raise SystemExit(run(sys.argv[1:]))


if __name__ == "__main__":
    main()
