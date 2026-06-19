#!/usr/bin/env python3
"""Command-line entry point for the port scanner.

Examples:
    python main.py scanme.example.com -p 1-1024
    python main.py 192.168.1.10 -p 22,80,443 --banner
    python main.py 10.0.0.5 -p 1-65535 --workers 500 --format json -o scan.json
"""

from __future__ import annotations

import argparse
import sys
from typing import List

from scanner.core import ScanConfig, parse_ports, scan
from scanner.output import format_json, format_text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="port-scanner",
        description="Concurrent TCP connect port scanner (educational use).",
    )
    parser.add_argument("host", help="target hostname or IP address")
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
    return parser


def run(argv: List[str]) -> int:
    args = build_parser().parse_args(argv)

    try:
        ports = parse_ports(args.ports)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.timeout <= 0:
        print("error: timeout must be positive", file=sys.stderr)
        return 2
    if args.workers < 1:
        print("error: workers must be at least 1", file=sys.stderr)
        return 2

    config = ScanConfig(
        timeout=args.timeout,
        workers=args.workers,
        grab_banners=args.banner,
    )

    try:
        results = list(scan(args.host, ports, config))
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nscan interrupted", file=sys.stderr)
        return 130

    if args.format == "json":
        rendered = format_json(args.host, results)
    else:
        rendered = format_text(args.host, results, show_all=args.all)

    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(rendered + "\n")
        except OSError as exc:
            print(f"error: could not write '{args.output}': {exc}", file=sys.stderr)
            return 1
        print(f"results written to {args.output}", file=sys.stderr)
    else:
        print(rendered)

    return 0


def main() -> None:
    raise SystemExit(run(sys.argv[1:]))


if __name__ == "__main__":
    main()
