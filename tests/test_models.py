"""Tests for honeypot data models."""

from datetime import datetime, timedelta, timezone

from honeypot_logger.models import AttackerProfile, HoneypotEvent, Session


class TestHoneypotEvent:
    def test_create(self):
        ev = HoneypotEvent(
            service="ssh", source_ip="198.51.100.1", source_port=12345,
            timestamp=datetime.now(timezone.utc), event_type="connection",
        )
        assert ev.service == "ssh"
        assert ev.id is not None
        assert ev.session_id is not None

    def test_to_dict(self):
        ev = HoneypotEvent(
            service="http", source_ip="198.51.100.2", source_port=54321,
            timestamp=datetime(2026, 1, 15, tzinfo=timezone.utc),
            event_type="http_request", data={"path": "/admin"},
        )
        d = ev.to_dict()
        assert d["service"] == "http"
        assert d["source_ip"] == "198.51.100.2"
        assert d["data"]["path"] == "/admin"
        assert "2026-01-15" in d["timestamp"]

    def test_auto_id(self):
        a = HoneypotEvent(service="ssh", source_ip="198.51.100.1", source_port=1,
                          timestamp=datetime.now(timezone.utc), event_type="x")
        b = HoneypotEvent(service="ssh", source_ip="198.51.100.1", source_port=1,
                          timestamp=datetime.now(timezone.utc), event_type="x")
        assert a.id != b.id


class TestSession:
    def test_duration(self):
        start = datetime(2026, 6, 1, 10, 0, tzinfo=timezone.utc)
        end = datetime(2026, 6, 1, 10, 5, tzinfo=timezone.utc)
        s = Session(session_id="s1", source_ip="198.51.100.1", service="ssh",
                    start_time=start, end_time=end)
        assert s.duration_seconds == 300.0

    def test_event_count(self):
        s = Session(session_id="s1", source_ip="198.51.100.1", service="ssh",
                    start_time=datetime.now(timezone.utc))
        assert s.event_count == 0


class TestAttackerProfile:
    def test_is_scanner(self):
        p = AttackerProfile(
            source_ip="198.51.100.1",
            first_seen=datetime.now(timezone.utc),
            last_seen=datetime.now(timezone.utc),
            services_targeted=["ssh", "http"],
        )
        assert p.is_scanner is True

    def test_not_scanner_single_service(self):
        p = AttackerProfile(
            source_ip="198.51.100.1",
            first_seen=datetime.now(timezone.utc),
            last_seen=datetime.now(timezone.utc),
            services_targeted=["ssh"],
        )
        assert p.is_scanner is False

    def test_is_brute_forcer(self):
        creds = [{"username": f"user{i}", "password": "pass"} for i in range(5)]
        p = AttackerProfile(
            source_ip="198.51.100.1",
            first_seen=datetime.now(timezone.utc),
            last_seen=datetime.now(timezone.utc),
            credentials_attempted=creds,
        )
        assert p.is_brute_forcer is True

    def test_threat_score_low(self):
        p = AttackerProfile(
            source_ip="198.51.100.1",
            first_seen=datetime.now(timezone.utc),
            last_seen=datetime.now(timezone.utc),
            total_events=1,
            services_targeted=["ssh"],
        )
        assert p.threat_score < 20

    def test_threat_score_high(self):
        p = AttackerProfile(
            source_ip="198.51.100.1",
            first_seen=datetime.now(timezone.utc),
            last_seen=datetime.now(timezone.utc),
            total_events=50,
            services_targeted=["ssh", "http", "smb"],
            credentials_attempted=[{"u": "r", "p": "p"}] * 10,
            payloads=["exec"],
        )
        assert p.threat_score >= 50
