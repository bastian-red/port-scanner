# Port Scanner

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
- Flexible port specification: single ports, lists, and ranges
- Concurrent scanning via a thread pool for speed
- Optional banner grabbing on open ports
- Service name resolution from the system services database
- Output as a human-readable table or JSON

### A note on SYN scanning

A raw-socket SYN ("half-open") scan requires root privileges and a packet
crafting library such as Scapy. To keep this project dependency-free and
runnable as an unprivileged user, it implements the TCP connect scan. The
connect and SYN approaches reach the same conclusion about whether a port is
open; they differ in how the handshake is completed.

## Requirements

- Python 3.9 or newer
- No runtime dependencies (standard library only)
- `pytest` for running the test suite

## Installation

```bash
git clone <your-repo-url>
cd port-scanner
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
# Scan the default range (1-1024)
python main.py 127.0.0.1

# Scan specific ports
python main.py 127.0.0.1 -p 22,80,443

# Scan a range with banner grabbing
python main.py 127.0.0.1 -p 1-1024 --banner

# Tune concurrency and timeout, export JSON to a file
python main.py 127.0.0.1 -p 1-65535 --workers 500 --timeout 0.5 \
    --format json -o scan.json
```

### Options

| Flag                | Description                                          | Default |
| ------------------- | ---------------------------------------------------- | ------- |
| `host`              | Target hostname or IP address (positional)           | -       |
| `-p`, `--ports`     | Ports to scan, e.g. `22,80,443` or `1-1024`          | 1-1024  |
| `-t`, `--timeout`   | Per-port connection timeout in seconds               | 1.0     |
| `-w`, `--workers`   | Maximum concurrent worker threads                    | 100     |
| `-b`, `--banner`    | Attempt banner grabbing on open ports                | off     |
| `-f`, `--format`    | Output format: `text` or `json`                      | text    |
| `-o`, `--output`    | Write output to a file instead of stdout             | stdout  |
| `--all`             | In text format, also show closed and filtered ports  | off     |

### Example output

```
Scan report for 127.0.0.1
PORT    STATE     SERVICE         BANNER
22      open      ssh             SSH-2.0-OpenSSH_9.2
80      open      http            Server: nginx
```

## Architecture

```
port-scanner/
├── scanner/
│   ├── __init__.py     # package exports
│   ├── core.py         # port parsing and concurrent scan logic
│   ├── banner.py       # banner grabbing on open sockets
│   └── output.py       # text and JSON formatting
├── tests/
│   ├── test_core.py    # parsing and scan behavior
│   └── test_output.py  # formatting behavior
├── main.py             # argparse CLI entry point
├── requirements.txt
├── pytest.ini
└── README.md
```

The scan flow:

1. `main.py` parses CLI arguments and builds a `ScanConfig`.
2. `core.scan` resolves the host, then dispatches one `scan_port` call per
   port across a `ThreadPoolExecutor`, yielding results as they complete.
3. For open ports, `banner.grab_banner` optionally reads a service banner.
4. `output` renders the collected `ScanResult` objects as text or JSON.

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
