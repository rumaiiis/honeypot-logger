"""Fake SSH server honeypot that captures authentication attempts."""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone
from typing import Optional

from honeypot_logger.config import SSHConfig
from honeypot_logger.logger import HoneypotLogger
from honeypot_logger.models import HoneypotEvent
from honeypot_logger.storage import EventStore

logger = logging.getLogger(__name__)


class SSHHoneypot:
    """Simulated SSH server that logs connection and authentication attempts."""

    def __init__(
        self,
        config: Optional[SSHConfig] = None,
        event_logger: Optional[HoneypotLogger] = None,
        store: Optional[EventStore] = None,
    ):
        self.config = config or SSHConfig()
        self.event_logger = event_logger
        self.store = store
        self._server = None

    def record_connection(self, source_ip: str, source_port: int, client_version: str = "") -> HoneypotEvent:
        event = HoneypotEvent(
            service="ssh",
            source_ip=source_ip,
            source_port=source_port,
            destination_port=self.config.port,
            timestamp=datetime.now(timezone.utc),
            event_type="connection",
            data={"client_version": client_version, "banner": self.config.banner},
        )
        self._emit(event)
        return event

    def record_auth_attempt(
        self, source_ip: str, source_port: int,
        username: str, password: str, session_id: str = "",
    ) -> HoneypotEvent:
        event = HoneypotEvent(
            service="ssh",
            source_ip=source_ip,
            source_port=source_port,
            destination_port=self.config.port,
            timestamp=datetime.now(timezone.utc),
            event_type="auth_attempt",
            data={"username": username, "password": password},
            session_id=session_id or None,
        )
        if not session_id:
            event.session_id = event.session_id
        self._emit(event)
        return event

    def record_disconnect(self, source_ip: str, source_port: int, session_id: str = "") -> HoneypotEvent:
        event = HoneypotEvent(
            service="ssh",
            source_ip=source_ip,
            source_port=source_port,
            destination_port=self.config.port,
            timestamp=datetime.now(timezone.utc),
            event_type="disconnect",
            data={},
            session_id=session_id or None,
        )
        self._emit(event)
        return event

    def _emit(self, event: HoneypotEvent) -> None:
        if self.event_logger:
            self.event_logger.log_event(event)
        if self.store:
            self.store.insert_event(event)
