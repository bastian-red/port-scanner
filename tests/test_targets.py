"""Tests for target expansion."""

import pytest

from scanner.targets import MAX_HOSTS, expand_targets


class TestExpandTargets:
    def test_single_ip_passthrough(self):
        assert expand_targets(["127.0.0.1"]) == ["127.0.0.1"]

    def test_hostname_passthrough(self):
        assert expand_targets(["example.com"]) == ["example.com"]

    def test_ipv6_literal_passthrough(self):
        assert expand_targets(["::1"]) == ["::1"]

    def test_cidr_expands_to_usable_hosts(self):
        # A /30 has two usable hosts (network and broadcast excluded).
        hosts = expand_targets(["192.168.1.0/30"])
        assert hosts == ["192.168.1.1", "192.168.1.2"]

    def test_single_host_cidr(self):
        assert expand_targets(["10.0.0.5/32"]) == ["10.0.0.5"]

    def test_dedup_preserves_order(self):
        assert expand_targets(["10.0.0.1", "10.0.0.2", "10.0.0.1"]) == [
            "10.0.0.1",
            "10.0.0.2",
        ]

    def test_blank_specs_ignored(self):
        assert expand_targets(["", "  ", "10.0.0.1"]) == ["10.0.0.1"]

    def test_invalid_cidr_raises(self):
        with pytest.raises(ValueError):
            expand_targets(["192.168.1.0/33"])

    def test_empty_raises(self):
        with pytest.raises(ValueError):
            expand_targets([])

    def test_over_cap_raises(self):
        # /8 is ~16M hosts, far past MAX_HOSTS.
        with pytest.raises(ValueError, match=str(MAX_HOSTS)):
            expand_targets(["10.0.0.0/8"])
