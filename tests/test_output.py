"""Tests for output formatting."""

import json

from scanner.core import PortState, ScanResult
from scanner.output import format_json, format_text, to_dicts


def sample_results():
    return [
        ScanResult(port=80, state=PortState.OPEN, service="http", banner="Server: nginx"),
        ScanResult(port=22, state=PortState.OPEN, service="ssh", banner=None),
        ScanResult(port=81, state=PortState.CLOSED),
    ]


class TestToDicts:
    def test_open_count_and_sorting(self):
        data = to_dicts("host", sample_results())
        assert data["host"] == "host"
        assert data["open_count"] == 2
        assert [r["port"] for r in data["results"]] == [22, 80, 81]


class TestFormatJson:
    def test_produces_valid_json(self):
        rendered = format_json("host", sample_results())
        parsed = json.loads(rendered)
        assert parsed["open_count"] == 2
        assert parsed["results"][1]["service"] == "http"


class TestFormatText:
    def test_shows_only_open_by_default(self):
        rendered = format_text("host", sample_results())
        assert "80" in rendered
        assert "22" in rendered
        assert "81" not in rendered.split("\n", 1)[1]

    def test_show_all_includes_closed(self):
        rendered = format_text("host", sample_results(), show_all=True)
        assert "closed" in rendered

    def test_no_open_ports_message(self):
        results = [ScanResult(port=81, state=PortState.CLOSED)]
        rendered = format_text("host", results)
        assert "No open ports found." in rendered
