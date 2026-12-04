"""Tests for event storage."""

from datetime import datetime, timedelta, timezone

from honeypot_logger.models import HoneypotEvent
from honeypot_logger.storage import EventStore


class TestEventStore:
    def test_insert_and_retrieve(self, tmp_db):
        ev = HoneypotEvent(
            service="ssh", source_ip="198.51.100.10", source_port=12345,
            destination_port=2222, timestamp=datetime.now(timezone.utc),
            event_type="connection",
        )
        tmp_db.insert_event(ev)
        events = tmp_db.get_events()
        assert len(events) == 1
        assert events[0].source_ip == "198.51.100.10"

    def test_filter_by_service(self, tmp_db, sample_events):
        for ev in sample_events:
            tmp_db.insert_event(ev)
        ssh_events = tmp_db.get_events(service="ssh")
        assert all(e.service == "ssh" for e in ssh_events)

    def test_filter_by_ip(self, tmp_db, sample_events):
        for ev in sample_events:
            tmp_db.insert_event(ev)
        events = tmp_db.get_events(source_ip="203.0.113.50")
        assert all(e.source_ip == "203.0.113.50" for e in events)

    def test_filter_by_time(self, tmp_db, sample_events):
        for ev in sample_events:
            tmp_db.insert_event(ev)
        since = datetime.now(timezone.utc) - timedelta(minutes=25)
        events = tmp_db.get_events(since=since)
        assert len(events) >= 1

    def test_unique_ips(self, tmp_db, sample_events):
        for ev in sample_events:
            tmp_db.insert_event(ev)
        ips = tmp_db.get_unique_ips()
        assert len(ips) == 3

    def test_count_events(self, tmp_db, sample_events):
        for ev in sample_events:
            tmp_db.insert_event(ev)
        assert tmp_db.count_events() == len(sample_events)
        assert tmp_db.count_events(service="ssh") == 5

    def test_service_stats(self, tmp_db, sample_events):
        for ev in sample_events:
            tmp_db.insert_event(ev)
        stats = tmp_db.get_service_stats()
        assert "ssh" in stats
        assert "http" in stats

    def test_top_attackers(self, tmp_db, sample_events):
        for ev in sample_events:
            tmp_db.insert_event(ev)
        top = tmp_db.get_top_attackers(limit=2)
        assert len(top) == 2
        assert top[0]["source_ip"] == "198.51.100.10"

    def test_clear_all(self, tmp_db, sample_events):
        for ev in sample_events:
            tmp_db.insert_event(ev)
        cleared = tmp_db.clear_events()
        assert cleared == len(sample_events)
        assert tmp_db.count_events() == 0

    def test_clear_by_service(self, tmp_db, sample_events):
        for ev in sample_events:
            tmp_db.insert_event(ev)
        cleared = tmp_db.clear_events(service="ssh")
        assert cleared == 5
        assert tmp_db.count_events(service="ssh") == 0
        assert tmp_db.count_events() > 0
