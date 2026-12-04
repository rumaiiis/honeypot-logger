"""Tests for IOC export (STIX and CSV)."""

import csv
import json
from datetime import datetime, timezone

from honeypot_logger.analyzer import build_attacker_profiles
from honeypot_logger.ioc_exporter import export_csv, export_stix


class TestSTIXExport:
    def test_creates_bundle(self, tmp_path, sample_events):
        profiles = build_attacker_profiles(sample_events)
        path = export_stix(profiles, str(tmp_path / "iocs.stix.json"))
        with open(path) as f:
            bundle = json.load(f)
        assert bundle["type"] == "bundle"
        assert len(bundle["objects"]) > 0

    def test_includes_indicators(self, tmp_path, sample_events):
        profiles = build_attacker_profiles(sample_events)
        path = export_stix(profiles, str(tmp_path / "iocs.stix.json"))
        with open(path) as f:
            bundle = json.load(f)
        indicators = [o for o in bundle["objects"] if o["type"] == "indicator"]
        assert len(indicators) == len(profiles)

    def test_indicator_pattern(self, tmp_path, sample_events):
        profiles = build_attacker_profiles(sample_events)
        path = export_stix(profiles, str(tmp_path / "iocs.stix.json"))
        with open(path) as f:
            bundle = json.load(f)
        indicator = next(o for o in bundle["objects"] if o["type"] == "indicator")
        assert "ipv4-addr:value" in indicator["pattern"]


class TestCSVExport:
    def test_creates_file(self, tmp_path, sample_events):
        profiles = build_attacker_profiles(sample_events)
        path = export_csv(profiles, str(tmp_path / "iocs.csv"))
        with open(path) as f:
            reader = csv.DictReader(f)
            rows = list(reader)
        assert len(rows) == len(profiles)

    def test_csv_columns(self, tmp_path, sample_events):
        profiles = build_attacker_profiles(sample_events)
        path = export_csv(profiles, str(tmp_path / "iocs.csv"))
        with open(path) as f:
            reader = csv.DictReader(f)
            row = next(reader)
        assert "source_ip" in row
        assert "threat_score" in row
        assert "is_scanner" in row
