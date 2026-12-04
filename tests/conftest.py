"""Shared fixtures for honeypot-logger tests."""

from __future__ import annotations

import tempfile
from datetime import datetime, timedelta, timezone

import pytest

from honeypot_logger.models import HoneypotEvent
from honeypot_logger.storage import EventStore


@pytest.fixture
def tmp_db(tmp_path):
    db_path = str(tmp_path / "test.db")
    store = EventStore(db_path=db_path)
    yield store
    store.close()


@pytest.fixture
def sample_events():
    now = datetime.now(timezone.utc)
    return [
        HoneypotEvent(
            service="ssh", source_ip="198.51.100.10", source_port=44321,
            destination_port=2222, timestamp=now - timedelta(hours=2),
            event_type="auth_attempt",
            data={"username": "root", "password": "password123"},
            session_id="sess001",
        ),
        HoneypotEvent(
            service="ssh", source_ip="198.51.100.10", source_port=44322,
            destination_port=2222, timestamp=now - timedelta(hours=1, minutes=55),
            event_type="auth_attempt",
            data={"username": "admin", "password": "admin"},
            session_id="sess001",
        ),
        HoneypotEvent(
            service="ssh", source_ip="198.51.100.10", source_port=44323,
            destination_port=2222, timestamp=now - timedelta(hours=1, minutes=50),
            event_type="auth_attempt",
            data={"username": "root", "password": "toor"},
            session_id="sess001",
        ),
        HoneypotEvent(
            service="ssh", source_ip="198.51.100.10", source_port=44324,
            destination_port=2222, timestamp=now - timedelta(hours=1, minutes=45),
            event_type="auth_attempt",
            data={"username": "ubuntu", "password": "ubuntu"},
            session_id="sess001",
        ),
        HoneypotEvent(
            service="ssh", source_ip="198.51.100.10", source_port=44325,
            destination_port=2222, timestamp=now - timedelta(hours=1, minutes=40),
            event_type="auth_attempt",
            data={"username": "root", "password": "123456"},
            session_id="sess001",
        ),
        HoneypotEvent(
            service="http", source_ip="198.51.100.10", source_port=51234,
            destination_port=8080, timestamp=now - timedelta(hours=1),
            event_type="http_request",
            data={"method": "GET", "path": "/admin", "user_agent": "Mozilla/5.0"},
            session_id="sess002",
        ),
        HoneypotEvent(
            service="http", source_ip="203.0.113.50", source_port=52345,
            destination_port=8080, timestamp=now - timedelta(minutes=30),
            event_type="http_request",
            data={"method": "POST", "path": "/login", "user_agent": "curl/7.88", "payload": "user=admin&pass=test"},
            session_id="sess003",
        ),
        HoneypotEvent(
            service="smb", source_ip="203.0.113.50", source_port=49876,
            destination_port=4450, timestamp=now - timedelta(minutes=20),
            event_type="connection",
            data={"client_hostname": "ATTACKER-PC", "domain": "WORKGROUP"},
            session_id="sess004",
        ),
        HoneypotEvent(
            service="http", source_ip="198.51.100.99", source_port=60000,
            destination_port=8080, timestamp=now - timedelta(minutes=10),
            event_type="http_request",
            data={"method": "GET", "path": "/", "user_agent": "Nmap Scripting Engine"},
            session_id="sess005",
        ),
    ]
