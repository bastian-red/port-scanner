# Port Scanner

[![CI](https://github.com/bastian-red/port-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/bastian-red/port-scanner/actions/workflows/ci.yml)

A concurrent TCP port scanner written in Python using only the standard
library. It identifies open ports on a host to help you understand service
enumeration and attack surface, the same concept behind tools like Nmap.

## Scope and ethics

This project is for educational purposes only, covering both defensive and
offensive learning. Run it only against hosts you own or are explicitly
authorized to test (your own machines, VMs, or controlled lab containers).
Scanning systems without permission may be illegal in your jurisdiction.

## Features

- TCP connect scan (full three-way handshake, no privileges required)
- IPv4 and IPv6 targets (resolved via `getaddrinfo`)
- Multiple targets in one run, including CIDR blocks (e.g. `192.168.1.0/24`)
- Flexible port specification: single ports, lists, and ranges
- Concurrent scanning via a thread pool for speed
- Live progress counter and a timing summary (ports scanned, elapsed time)
- Optional protocol-aware banner grabbing on open ports (HTTP probe for web ports)
- Service name resolution from the system services database
- Output as a human-readable table or JSON
- Installable as a `port-scanner` console command

### A note on SYN scanning

A raw-socket SYN ("half-open") scan requires root privileges and a packet
crafting library such as Scapy. To keep this project dependency-free and
runnable as an unprivileged user, it implements the TCP connect scan. The
connect and SYN approaches reach the same conclusion about whether a port is
open; they differ in how the handshake is completed.

## Requirements

- Python 3.11 or newer
- No runtime dependencies (standard library only)
- `pytest` for running the test suite

## Installation

```bash
git clone <your-repo-url>
cd port-scanner
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"   # installs the package, the `port-scanner` command, and dev tools
```

Once installed you can run either `port-scanner ...` or `python main.py ...`;
they are equivalent.

![Scanning loopback with banner grabbing: three open ports, each with the banner its service sent](assets/scan.svg)

## Usage

```bash
# Scan the default range (1-1024)
port-scanner 127.0.0.1

# Scan specific ports
port-scanner 127.0.0.1 -p 22,80,443

# IPv6 target
port-scanner ::1 -p 1-1024

# Scan a whole subnet (CIDR) and several hosts at once
port-scanner 192.168.1.0/24 10.0.0.5 -p 22,80,443

# Scan a range with banner grabbing
port-scanner 127.0.0.1 -p 1-1024 --banner

# Tune concurrency and timeout, export JSON to a file (no progress noise)
port-scanner 127.0.0.1 -p 1-65535 --workers 500 --timeout 0.5 \
    --format json -o scan.json --no-progress
```

### Options

| Flag                | Description                                            | Default |
| ------------------- | ------------------------------------------------------ | ------- |
| `targets`           | One or more hosts: hostname, IP, or CIDR (positional)  | -       |
| `-p`, `--ports`     | Ports to scan, e.g. `22,80,443` or `1-1024`            | 1-1024  |
| `-t`, `--timeout`   | Per-port connection timeout in seconds                 | 1.0     |
| `-w`, `--workers`   | Maximum concurrent worker threads                      | 100     |
| `-b`, `--banner`    | Attempt banner grabbing on open ports                  | off     |
| `-f`, `--format`    | Output format: `text` or `json`                        | text    |
| `-o`, `--output`    | Write output to a file instead of stdout               | stdout  |
| `--all`             | In text format, also show closed and filtered ports    | off     |
| `--no-progress`     | Disable the live progress counter on stderr            | off     |

The progress counter is written to stderr and is shown only on an interactive
terminal, so it never pollutes piped or redirected output.

### Example output

```
Scan report for 127.0.0.1
PORT    STATE     SERVICE         BANNER
22      open      ssh             SSH-2.0-OpenSSH_9.2
80      open      http            Server: nginx

Scanned 1024 ports across 1 host in 0.83s
```

## Architecture

```
port-scanner/
├── scanner/
│   ├── __init__.py     # package exports
│   ├── cli.py          # argparse CLI, progress, exit codes
│   ├── core.py         # resolution, port parsing, concurrent scan logic
│   ├── targets.py      # host/CIDR expansion
│   ├── banner.py       # protocol-aware banner grabbing on open sockets
│   └── output.py       # text and JSON formatting
├── tests/
│   ├── test_core.py    # parsing, resolution, and scan behavior
│   ├── test_targets.py # target/CIDR expansion
│   ├── test_banner.py  # banner grabbing
│   └── test_output.py  # formatting behavior
├── main.py             # thin wrapper around scanner.cli
├── pyproject.toml      # packaging, console script, ruff/mypy config
├── requirements.txt
├── pytest.ini
└── README.md
```

The scan flow:

1. `cli` parses CLI arguments, expands targets via `targets.expand_targets`,
   and builds a `ScanConfig`.
2. `core.scan_many` resolves each host (`getaddrinfo`, IPv4/IPv6), then
   dispatches one `scan_port` call per port across a `ThreadPoolExecutor`,
   collecting results and timing the run.
3. For open ports, `banner.grab_banner` optionally reads a service banner,
   choosing an HTTP probe for common web ports.
4. `output` renders the `ScanSummary` as text (one table per host plus a
   timing footer) or JSON.

## Running the tests

```bash
pytest
```

The tests bind a real listener on an ephemeral localhost port, so they
exercise the socket path end to end without touching any external host.

## How it works

A TCP connect scan attempts a normal `connect()` to each port:

- Connection succeeds: the port is **open**.
- Connection refused: the port is **closed** (host responded with RST).
- Connection times out or errors: the port is reported as **filtered**
  (no response, often a firewall dropping packets).

Concurrency comes from `concurrent.futures.ThreadPoolExecutor`. Because the
work is I/O bound (waiting on network responses), threads overlap their wait
time effectively despite the GIL.
