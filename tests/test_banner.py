"""Tests for banner grabbing."""

import socket
import threading

import pytest

from scanner.banner import _HTTP_PROBE, _probe_for_port, grab_banner


class TestProbeSelection:
    @pytest.mark.parametrize("port", [80, 8080, 8000, 8888])
    def test_http_ports_use_http_probe(self, port):
        assert _probe_for_port(port) == _HTTP_PROBE

    @pytest.mark.parametrize("port", [22, 25, 12345, None])
    def test_other_ports_use_generic_probe(self, port):
        assert _probe_for_port(port) != _HTTP_PROBE


def _connected_pair():
    """Return a connected (client, server) socket pair over localhost."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]

    holder = {}

    def accept():
        conn, _ = listener.accept()
        holder["server"] = conn

    thread = threading.Thread(target=accept)
    thread.start()
    client = socket.create_connection(("127.0.0.1", port), timeout=2)
    thread.join(timeout=2)
    listener.close()
    return client, holder["server"]


class TestGrabBanner:
    def test_reads_greeting(self):
        client, server = _connected_pair()
        try:
            server.sendall(b"SSH-2.0-OpenSSH_9.2\r\n")
            assert grab_banner(client, timeout=1.0, port=22) == "SSH-2.0-OpenSSH_9.2"
        finally:
            client.close()
            server.close()

    def test_silent_socket_returns_none(self):
        client, server = _connected_pair()
        try:
            # Server never responds, even after the probe.
            assert grab_banner(client, timeout=0.3, port=22) is None
        finally:
            client.close()
            server.close()

    def test_never_raises_on_closed_socket(self):
        client, server = _connected_pair()
        client.close()
        server.close()
        # Operating on a closed socket must not raise.
        assert grab_banner(client, timeout=0.3, port=80) is None
