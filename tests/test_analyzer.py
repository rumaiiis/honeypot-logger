"""Tests for event analyzer."""

from honeypot_logger.analyzer import (
    build_attacker_profiles,
    detect_brute_force,
    detect_scanning,
    get_top_credentials,
    get_top_paths,
)


class TestBuildAttackerProfiles:
    def test_groups_by_ip(self, sample_events):
        profiles = build_attacker_profiles(sample_events)
        ips = {p.source_ip for p in profiles}
        assert "198.51.100.10" in ips
        assert "203.0.113.50" in ips

    def test_sorted_by_threat_score(self, sample_events):
        profiles = build_attacker_profiles(sample_events)
        scores = [p.threat_score for p in profiles]
        assert scores == sorted(scores, reverse=True)

    def test_credentials_collected(self, sample_events):
        profiles = build_attacker_profiles(sample_events)
        attacker = next(p for p in profiles if p.source_ip == "198.51.100.10")
        assert len(attacker.credentials_attempted) == 5

    def test_services_tracked(self, sample_events):
        profiles = build_attacker_profiles(sample_events)
        attacker = next(p for p in profiles if p.source_ip == "198.51.100.10")
        assert "ssh" in attacker.services_targeted
        assert "http" in attacker.services_targeted

    def test_scanner_detected(self, sample_events):
        profiles = build_attacker_profiles(sample_events)
        scanner = next(p for p in profiles if p.source_ip == "203.0.113.50")
        assert scanner.is_scanner is True


class TestDetectBruteForce:
    def test_detects_brute_force(self, sample_events):
        alerts = detect_brute_force(sample_events, threshold=5)
        assert len(alerts) == 1
        assert alerts[0]["source_ip"] == "198.51.100.10"

    def test_threshold(self, sample_events):
        alerts = detect_brute_force(sample_events, threshold=10)
        assert len(alerts) == 0


class TestDetectScanning:
    def test_detects_multi_service(self, sample_events):
        alerts = detect_scanning(sample_events)
        scanner_ips = {a["source_ip"] for a in alerts}
        assert "198.51.100.10" in scanner_ips
        assert "203.0.113.50" in scanner_ips


class TestTopCredentials:
    def test_returns_top(self, sample_events):
        top = get_top_credentials(sample_events, limit=3)
        assert len(top) <= 3
        assert all("username" in c for c in top)
        assert top[0]["count"] >= top[-1]["count"]


class TestTopPaths:
    def test_returns_paths(self, sample_events):
        top = get_top_paths(sample_events)
        paths = {p["path"] for p in top}
        assert "/admin" in paths or "/login" in paths or "/" in paths
