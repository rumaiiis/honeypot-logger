"""Tests for CLI module."""

from __future__ import annotations

from unittest.mock import patch

import pytest

from honeypot_logger.cli import _build_demo_data, main


class TestDemoData:
    def test_returns_seven_profiles(self):
        profiles = _build_demo_data()
        assert len(profiles) == 7

    def test_uses_rfc5737_ips(self):
        profiles = _build_demo_data()
        for p in profiles:
            assert (
                p.source_ip.startswith("192.0.2.")
                or p.source_ip.startswith("198.51.100.")
                or p.source_ip.startswith("203.0.113.")
            ), f"Non-RFC5737 IP: {p.source_ip}"

    def test_sorted_by_threat_score_descending(self):
        profiles = _build_demo_data()
        scores = [p.threat_score for p in profiles]
        assert scores == sorted(scores, reverse=True)

    def test_all_profiles_have_events(self):
        profiles = _build_demo_data()
        for p in profiles:
            assert p.total_events > 0

    def test_all_profiles_have_sessions(self):
        profiles = _build_demo_data()
        for p in profiles:
            assert len(p.sessions) > 0

    def test_deterministic_with_seed(self):
        a = _build_demo_data()
        b = _build_demo_data()
        assert [p.source_ip for p in a] == [p.source_ip for p in b]


class TestMainEntrypoint:
    def test_no_args_prints_help(self, capsys):
        with pytest.raises(SystemExit):
            with patch("sys.argv", ["honeypot", "--help"]):
                main()
        captured = capsys.readouterr()
        assert "honeypot" in captured.out

    def test_demo_flag_generates_report(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        with patch("sys.argv", ["honeypot", "--demo"]):
            main()
        assert (tmp_path / "demo-report.html").exists()
