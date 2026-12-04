"""Structured JSON logging for honeypot events."""

from __future__ import annotations

import json
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from honeypot_logger.models import HoneypotEvent

logger = logging.getLogger(__name__)


class HoneypotLogger:
    """Structured event logger that writes JSON lines to file and/or stdout."""

    def __init__(
        self,
        log_file: Optional[str] = None,
        json_format: bool = True,
        stdout: bool = True,
    ):
        self.log_file = log_file
        self.json_format = json_format
        self.stdout = stdout
        self._events: list[dict] = []
        self._file_handle = None

        if log_file:
            path = Path(log_file)
            path.parent.mkdir(parents=True, exist_ok=True)
            self._file_handle = open(path, "a", encoding="utf-8")

    def log_event(self, event: HoneypotEvent) -> None:
        record = event.to_dict()
        self._events.append(record)

        if self.json_format:
            line = json.dumps(record, default=str)
        else:
            line = (
                f"[{record['timestamp']}] {record['service'].upper()} "
                f"{record['source_ip']}:{record['source_port']} "
                f"-> :{record['destination_port']} "
                f"{record['event_type']} {record.get('data', {})}"
            )

        if self._file_handle:
            self._file_handle.write(line + "\n")
            self._file_handle.flush()

        if self.stdout:
            logger.info(line)

    def get_events(self) -> list[dict]:
        return list(self._events)

    def close(self) -> None:
        if self._file_handle:
            self._file_handle.close()
            self._file_handle = None


def parse_log_file(path: str) -> list[dict]:
    """Parse a JSON-lines honeypot log file."""
    events = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return events
