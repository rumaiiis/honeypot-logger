"""Data models for honeypot events and attacker profiles."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional
import uuid


@dataclass
class HoneypotEvent:
    service: str
    source_ip: str
    source_port: int
    timestamp: datetime
    event_type: str
    data: dict = field(default_factory=dict)
    session_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    destination_port: int = 0
    id: Optional[str] = None

    def __post_init__(self):
        if self.id is None:
            self.id = uuid.uuid4().hex

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "service": self.service,
            "source_ip": self.source_ip,
            "source_port": self.source_port,
            "destination_port": self.destination_port,
            "timestamp": self.timestamp.isoformat(),
            "event_type": self.event_type,
            "session_id": self.session_id,
            "data": self.data,
        }


@dataclass
class Session:
    session_id: str
    source_ip: str
    service: str
    start_time: datetime
    events: list[HoneypotEvent] = field(default_factory=list)
    end_time: Optional[datetime] = None

    @property
    def duration_seconds(self) -> float:
        end = self.end_time or datetime.now(timezone.utc)
        return (end - self.start_time).total_seconds()

    @property
    def event_count(self) -> int:
        return len(self.events)


@dataclass
class AttackerProfile:
    source_ip: str
    first_seen: datetime
    last_seen: datetime
    total_events: int = 0
    services_targeted: list[str] = field(default_factory=list)
    sessions: list[str] = field(default_factory=list)
    credentials_attempted: list[dict] = field(default_factory=list)
    paths_requested: list[str] = field(default_factory=list)
    user_agents: list[str] = field(default_factory=list)
    payloads: list[str] = field(default_factory=list)

    @property
    def is_scanner(self) -> bool:
        return len(self.services_targeted) >= 2

    @property
    def is_brute_forcer(self) -> bool:
        return len(self.credentials_attempted) >= 5

    @property
    def threat_score(self) -> int:
        score = 0
        score += min(self.total_events, 20)
        score += len(self.services_targeted) * 5
        score += min(len(self.credentials_attempted), 10) * 2
        if self.payloads:
            score += 15
        return min(score, 100)
