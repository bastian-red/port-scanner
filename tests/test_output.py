"""Tests for output formatting."""

import json

from scanner.core import HostReport, PortState, ScanResult, ScanSummary
from scanner.output import format_json, format_text, to_dict


def sample_summary():
    report = HostReport(
        host="host",
        resolved="127.0.0.1",
        results=[
            ScanResult(
                port=80, state=PortState.OPEN, service="http", banner="Server: nginx"
            ),
            ScanResult(port=22, state=PortState.OPEN, service="ssh", banner=None),
            ScanResult(port=81, state=PortState.CLOSED),
        ],
    )
    return ScanSummary(
        reports=[report], ports_scanned=3, hosts_scanned=1, duration=0.42
    )


def multi_host_summary():
    good = HostReport(
        host="10.0.0.1",
        resolved="10.0.0.1",
        results=[ScanResult(port=80, state=PortState.OPEN, service="http")],
    )
    bad = HostReport(host="bad.invalid", resolved=None, error="could not resolve")
    return ScanSummary(
        reports=[good, bad], ports_scanned=2, hosts_scanned=2, duration=1.5
    )


class TestToDict:
    def test_open_count_sorting_and_totals(self):
        data = to_dict(sample_summary())
        assert data["hosts_scanned"] == 1
        assert data["ports_scanned"] == 3
        assert data["duration"] == 0.42
        host = data["hosts"][0]
        assert host["host"] == "host"
        assert host["open_count"] == 2
        assert [r["port"] for r in host["results"]] == [22, 80, 81]

    def test_error_host_serialised(self):
        data = to_dict(multi_host_summary())
        assert data["hosts"][1]["error"] == "could not resolve"
        assert data["hosts"][1]["results"] == []


class TestFormatJson:
    def test_produces_valid_json(self):
        parsed = json.loads(format_json(sample_summary()))
        assert parsed["hosts"][0]["open_count"] == 2
        assert parsed["hosts"][0]["results"][1]["service"] == "http"


class TestFormatText:
    def test_shows_only_open_by_default(self):
        rendered = format_text(sample_summary())
        assert "80" in rendered
        assert "22" in rendered
        # 81 is closed and must be hidden in the per-host table.
        assert "closed" not in rendered

    def test_show_all_includes_closed(self):
        rendered = format_text(sample_summary(), show_all=True)
        assert "closed" in rendered

    def test_footer_reports_totals_and_duration(self):
        rendered = format_text(sample_summary())
        assert "Scanned 3 ports across 1 host in 0.42s" in rendered

    def test_multi_host_blocks_and_error(self):
        rendered = format_text(multi_host_summary())
        assert "Scan report for 10.0.0.1" in rendered
        assert "Scan report for bad.invalid" in rendered
        assert "error: could not resolve" in rendered
        assert "across 2 hosts" in rendered

    def test_no_open_ports_message(self):
        report = HostReport(
            host="host",
            resolved="host",
            results=[ScanResult(port=81, state=PortState.CLOSED)],
        )
        summary = ScanSummary(
            reports=[report], ports_scanned=1, hosts_scanned=1, duration=0.1
        )
        assert "No open ports found." in format_text(summary)
