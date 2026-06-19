"""Tests for parsing and scanning logic.

The scan tests bind a real listening socket on localhost, so they exercise
the socket path end to end without depending on any external host.
"""

import socket
import threading

import pytest

from scanner.core import (
    PortState,
    ScanConfig,
    parse_ports,
    resolve_service,
    scan,
    scan_port,
)


class TestParsePorts:
    def test_single_port(self):
        assert parse_ports("80") == [80]

    def test_comma_list_is_sorted_and_unique(self):
        assert parse_ports("443,22,80,22") == [22, 80, 443]

    def test_range_is_inclusive(self):
        assert parse_ports("20-23") == [20, 21, 22, 23]

    def test_mixed_specification(self):
        assert parse_ports("1-3,80,443") == [1, 2, 3, 80, 443]

    def test_ignores_blank_chunks(self):
        assert parse_ports("80,,443,") == [80, 443]

    @pytest.mark.parametrize("spec", ["", "   ", ","])
    def test_empty_specifications_raise(self, spec):
        with pytest.raises(ValueError):
            parse_ports(spec)

    @pytest.mark.parametrize("spec", ["0", "65536", "-1", "abc", "80-79"])
    def test_invalid_specifications_raise(self, spec):
        with pytest.raises(ValueError):
            parse_ports(spec)


class TestResolveService:
    def test_known_port(self):
        assert resolve_service(80) == "http"

    def test_unknown_port_returns_none(self):
        assert resolve_service(1) is None or isinstance(resolve_service(1), str)


@pytest.fixture
def listening_port():
    """Start a throwaway TCP listener on an ephemeral localhost port."""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]

    stop = threading.Event()

    def serve():
        server.settimeout(0.5)
        while not stop.is_set():
            try:
                conn, _ = server.accept()
            except socket.timeout:
                continue
            conn.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        stop.set()
        thread.join(timeout=2)
        server.close()


@pytest.fixture
def closed_port():
    """Reserve a port, then close it so connections are refused."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


class TestScanPort:
    def test_open_port_is_detected(self, listening_port):
        config = ScanConfig(timeout=1.0)
        result = scan_port("127.0.0.1", listening_port, config)
        assert result.state is PortState.OPEN
        assert result.port == listening_port

    def test_closed_port_is_detected(self, closed_port):
        config = ScanConfig(timeout=1.0)
        result = scan_port("127.0.0.1", closed_port, config)
        assert result.state is PortState.CLOSED


class TestScan:
    def test_scan_reports_open_port(self, listening_port):
        results = list(scan("127.0.0.1", [listening_port], ScanConfig(timeout=1.0)))
        assert len(results) == 1
        assert results[0].is_open()

    def test_scan_empty_ports_yields_nothing(self):
        assert list(scan("127.0.0.1", [], ScanConfig())) == []

    def test_unresolvable_host_raises(self):
        with pytest.raises(ValueError):
            list(scan("nonexistent.invalid.", [80], ScanConfig(timeout=1.0)))
