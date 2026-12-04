"""Fake HTTP server honeypot that captures web requests."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Optional

from honeypot_logger.config import HTTPConfig
from honeypot_logger.logger import HoneypotLogger
from honeypot_logger.models import HoneypotEvent
from honeypot_logger.storage import EventStore

logger = logging.getLogger(__name__)


class HTTPHoneypot:
    """Simulated HTTP server that logs requests, paths, user agents, and payloads."""

    def __init__(
        self,
        config: Optional[HTTPConfig] = None,
        event_logger: Optional[HoneypotLogger] = None,
        store: Optional[EventStore] = None,
    ):
        self.config = config or HTTPConfig()
        self.event_logger = event_logger
        self.store = store

    def record_request(
        self,
        source_ip: str,
        source_port: int,
        method: str,
        path: str,
        user_agent: str = "",
        payload: str = "",
        headers: Optional[dict] = None,
        session_id: str = "",
    ) -> HoneypotEvent:
        status = self.config.status_codes.get(path, 404)
        event = HoneypotEvent(
            service="http",
            source_ip=source_ip,
            source_port=source_port,
            destination_port=self.config.port,
            timestamp=datetime.now(timezone.utc),
            event_type="http_request",
            data={
                "method": method,
                "path": path,
                "user_agent": user_agent,
                "payload": payload,
                "status_code": status,
                "headers": headers or {},
            },
            session_id=session_id or None,
        )
        self._emit(event)
        return event

    def get_response(self, path: str) -> tuple[int, str]:
        """Return (status_code, body) for the given path."""
        status = self.config.status_codes.get(path, 404)
        body = self.config.fake_pages.get(path, "<html><body><h1>404 Not Found</h1></body></html>")
        return status, body

    def _emit(self, event: HoneypotEvent) -> None:
        if self.event_logger:
            self.event_logger.log_event(event)
        if self.store:
            self.store.insert_event(event)
