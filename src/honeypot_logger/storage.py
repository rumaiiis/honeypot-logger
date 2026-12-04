"""SQLite storage for honeypot events."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from honeypot_logger.models import HoneypotEvent

_DEFAULT_DB = "~/.honeypot-logger/events.db"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY,
    service TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    source_port INTEGER NOT NULL,
    destination_port INTEGER NOT NULL DEFAULT 0,
    timestamp TEXT NOT NULL,
    event_type TEXT NOT NULL,
    session_id TEXT NOT NULL,
    data TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_events_ip ON events(source_ip);
CREATE INDEX IF NOT EXISTS idx_events_service ON events(service);
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_session ON events(session_id);
"""


class EventStore:
    def __init__(self, db_path: Optional[str] = None):
        if db_path is None:
            db_path = str(Path(_DEFAULT_DB).expanduser())
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(db_path)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SCHEMA)

    def insert_event(self, event: HoneypotEvent) -> None:
        self._conn.execute(
            """INSERT OR REPLACE INTO events
            (id, service, source_ip, source_port, destination_port,
             timestamp, event_type, session_id, data)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                event.id,
                event.service,
                event.source_ip,
                event.source_port,
                event.destination_port,
                event.timestamp.isoformat(),
                event.event_type,
                event.session_id,
                json.dumps(event.data),
            ),
        )
        self._conn.commit()

    def get_events(
        self,
        service: Optional[str] = None,
        source_ip: Optional[str] = None,
        since: Optional[datetime] = None,
        until: Optional[datetime] = None,
        event_type: Optional[str] = None,
        limit: int = 1000,
    ) -> list[HoneypotEvent]:
        query = "SELECT * FROM events WHERE 1=1"
        params: list = []

        if service:
            query += " AND service = ?"
            params.append(service)
        if source_ip:
            query += " AND source_ip = ?"
            params.append(source_ip)
        if since:
            query += " AND timestamp >= ?"
            params.append(since.isoformat())
        if until:
            query += " AND timestamp <= ?"
            params.append(until.isoformat())
        if event_type:
            query += " AND event_type = ?"
            params.append(event_type)

        query += " ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)

        rows = self._conn.execute(query, params).fetchall()
        return [self._row_to_event(r) for r in rows]

    def get_unique_ips(self) -> list[str]:
        rows = self._conn.execute(
            "SELECT DISTINCT source_ip FROM events ORDER BY source_ip"
        ).fetchall()
        return [r["source_ip"] for r in rows]

    def count_events(self, service: Optional[str] = None) -> int:
        if service:
            row = self._conn.execute(
                "SELECT COUNT(*) as cnt FROM events WHERE service = ?", (service,)
            ).fetchone()
        else:
            row = self._conn.execute("SELECT COUNT(*) as cnt FROM events").fetchone()
        return row["cnt"]

    def get_service_stats(self) -> dict[str, int]:
        rows = self._conn.execute(
            "SELECT service, COUNT(*) as cnt FROM events GROUP BY service ORDER BY cnt DESC"
        ).fetchall()
        return {r["service"]: r["cnt"] for r in rows}

    def get_top_attackers(self, limit: int = 10) -> list[dict]:
        rows = self._conn.execute(
            """SELECT source_ip, COUNT(*) as cnt,
                      COUNT(DISTINCT service) as services,
                      MIN(timestamp) as first_seen,
                      MAX(timestamp) as last_seen
               FROM events
               GROUP BY source_ip
               ORDER BY cnt DESC
               LIMIT ?""",
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]

    def clear_events(self, service: Optional[str] = None) -> int:
        if service:
            cursor = self._conn.execute(
                "DELETE FROM events WHERE service = ?", (service,)
            )
        else:
            cursor = self._conn.execute("DELETE FROM events")
        self._conn.commit()
        return cursor.rowcount

    def close(self) -> None:
        self._conn.close()

    @staticmethod
    def _row_to_event(row: sqlite3.Row) -> HoneypotEvent:
        return HoneypotEvent(
            id=row["id"],
            service=row["service"],
            source_ip=row["source_ip"],
            source_port=row["source_port"],
            destination_port=row["destination_port"],
            timestamp=datetime.fromisoformat(row["timestamp"]),
            event_type=row["event_type"],
            session_id=row["session_id"],
            data=json.loads(row["data"]),
        )
