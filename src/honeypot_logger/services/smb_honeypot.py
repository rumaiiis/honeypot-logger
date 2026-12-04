"""Fake SMB listener honeypot that captures connection attempts."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Optional

from honeypot_logger.config import SMBConfig
from honeypot_logger.logger import HoneypotLogger
from honeypot_logger.models import HoneypotEvent
from honeypot_logger.storage import EventStore

logger = logging.getLogger(__name__)


class SMBHoneypot:
    """Simulated SMB listener that logs connection and share access attempts."""

    def __init__(
        self,
        config: Optional[SMBConfig] = None,
        event_logger: Optional[HoneypotLogger] = None,
        store: Optional[EventStore] = None,
    ):
        self.config = config or SMBConfig()
        self.event_logger = event_logger
        self.store = store

    def record_connection(
        self,
        source_ip: str,
        source_port: int,
        client_hostname: str = "",
        session_id: str = "",
    ) -> HoneypotEvent:
        event = HoneypotEvent(
            service="smb",
            source_ip=source_ip,
            source_port=source_port,
            destination_port=self.config.port,
            timestamp=datetime.now(timezone.utc),
            event_type="connection",
            data={
                "client_hostname": client_hostname,
                "server_hostname": self.config.hostname,
                "domain": self.config.domain,
            },
            session_id=session_id or None,
        )
        self._emit(event)
        return event

    def record_share_access(
        self,
        source_ip: str,
        source_port: int,
        share_name: str,
        username: str = "",
        session_id: str = "",
    ) -> HoneypotEvent:
        event = HoneypotEvent(
            service="smb",
            source_ip=source_ip,
            source_port=source_port,
            destination_port=self.config.port,
            timestamp=datetime.now(timezone.utc),
            event_type="share_access",
            data={
                "share_name": share_name,
                "username": username,
                "hostname": self.config.hostname,
            },
            session_id=session_id or None,
        )
        self._emit(event)
        return event

    def record_auth_attempt(
        self,
        source_ip: str,
        source_port: int,
        username: str,
        domain: str = "",
        session_id: str = "",
    ) -> HoneypotEvent:
        event = HoneypotEvent(
            service="smb",
            source_ip=source_ip,
            source_port=source_port,
            destination_port=self.config.port,
            timestamp=datetime.now(timezone.utc),
            event_type="auth_attempt",
            data={
                "username": username,
                "domain": domain or self.config.domain,
                "password": "",
            },
            session_id=session_id or None,
        )
        self._emit(event)
        return event

    def _emit(self, event: HoneypotEvent) -> None:
        if self.event_logger:
            self.event_logger.log_event(event)
        if self.store:
            self.store.insert_event(event)
