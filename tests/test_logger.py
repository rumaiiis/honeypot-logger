"""Tests for structured event logger."""

import json
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from honeypot_logger.logger import HoneypotLogger, parse_log_file
from honeypot_logger.models import HoneypotEvent


class TestHoneypotLogger:
    def test_log_event_stores_in_memory(self):
        logger = HoneypotLogger(stdout=False)
        ev = HoneypotEvent(
            service="ssh", source_ip="198.51.100.1", source_port=1234,
            timestamp=datetime.now(timezone.utc), event_type="connection",
        )
        logger.log_event(ev)
        assert len(logger.get_events()) == 1

    def test_log_to_file(self, tmp_path):
        log_file = str(tmp_path / "test.jsonl")
        logger = HoneypotLogger(log_file=log_file, stdout=False)
        ev = HoneypotEvent(
            service="http", source_ip="198.51.100.2", source_port=5678,
            timestamp=datetime.now(timezone.utc), event_type="http_request",
            data={"path": "/admin"},
        )
        logger.log_event(ev)
        logger.close()

        content = Path(log_file).read_text()
        record = json.loads(content.strip())
        assert record["service"] == "http"
        assert record["data"]["path"] == "/admin"

    def test_multiple_events(self):
        logger = HoneypotLogger(stdout=False)
        for i in range(5):
            ev = HoneypotEvent(
                service="ssh", source_ip=f"198.51.100.{i}", source_port=i,
                timestamp=datetime.now(timezone.utc), event_type="connection",
            )
            logger.log_event(ev)
        assert len(logger.get_events()) == 5


class TestParseLogFile:
    def test_parse(self, tmp_path):
        log_file = str(tmp_path / "events.jsonl")
        lines = [
            json.dumps({"service": "ssh", "source_ip": "198.51.100.1"}),
            json.dumps({"service": "http", "source_ip": "198.51.100.2"}),
        ]
        Path(log_file).write_text("\n".join(lines) + "\n")
        events = parse_log_file(log_file)
        assert len(events) == 2

    def test_skip_invalid_json(self, tmp_path):
        log_file = str(tmp_path / "bad.jsonl")
        Path(log_file).write_text('{"valid": true}\nnot json\n{"also": "valid"}\n')
        events = parse_log_file(log_file)
        assert len(events) == 2
