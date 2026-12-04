"""Analyze honeypot events to build attacker profiles and detect patterns."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Optional

from honeypot_logger.models import AttackerProfile, HoneypotEvent


def build_attacker_profiles(events: list[HoneypotEvent]) -> list[AttackerProfile]:
    """Group events by source IP and build attacker profiles."""
    by_ip: dict[str, list[HoneypotEvent]] = defaultdict(list)
    for event in events:
        by_ip[event.source_ip].append(event)

    profiles = []
    for ip, ip_events in by_ip.items():
        ip_events.sort(key=lambda e: e.timestamp)

        credentials = []
        paths = []
        user_agents = []
        payloads = []
        services = set()
        sessions = set()

        for ev in ip_events:
            services.add(ev.service)
            sessions.add(ev.session_id)

            if ev.event_type == "auth_attempt":
                cred = {}
                if "username" in ev.data:
                    cred["username"] = ev.data["username"]
                if "password" in ev.data:
                    cred["password"] = ev.data["password"]
                if cred:
                    credentials.append(cred)

            if ev.event_type == "http_request":
                if "path" in ev.data:
                    paths.append(ev.data["path"])
                if "user_agent" in ev.data:
                    ua = ev.data["user_agent"]
                    if ua not in user_agents:
                        user_agents.append(ua)

            if "payload" in ev.data and ev.data["payload"]:
                payloads.append(ev.data["payload"])

        profiles.append(AttackerProfile(
            source_ip=ip,
            first_seen=ip_events[0].timestamp,
            last_seen=ip_events[-1].timestamp,
            total_events=len(ip_events),
            services_targeted=sorted(services),
            sessions=sorted(sessions),
            credentials_attempted=credentials,
            paths_requested=paths,
            user_agents=user_agents,
            payloads=payloads,
        ))

    profiles.sort(key=lambda p: p.threat_score, reverse=True)
    return profiles


def detect_brute_force(
    events: list[HoneypotEvent], threshold: int = 5
) -> list[dict]:
    """Detect brute force attempts by counting auth failures per IP."""
    auth_events = [e for e in events if e.event_type == "auth_attempt"]
    by_ip: dict[str, list[HoneypotEvent]] = defaultdict(list)
    for ev in auth_events:
        by_ip[ev.source_ip].append(ev)

    alerts = []
    for ip, ip_events in by_ip.items():
        if len(ip_events) >= threshold:
            usernames = [e.data.get("username", "") for e in ip_events]
            alerts.append({
                "type": "brute_force",
                "source_ip": ip,
                "attempts": len(ip_events),
                "unique_usernames": len(set(usernames)),
                "first_attempt": ip_events[0].timestamp.isoformat(),
                "last_attempt": ip_events[-1].timestamp.isoformat(),
                "service": ip_events[0].service,
            })

    alerts.sort(key=lambda a: a["attempts"], reverse=True)
    return alerts


def detect_scanning(events: list[HoneypotEvent]) -> list[dict]:
    """Detect scanning by IPs that hit multiple services."""
    by_ip: dict[str, set[str]] = defaultdict(set)
    for ev in events:
        by_ip[ev.source_ip].add(ev.service)

    alerts = []
    for ip, services in by_ip.items():
        if len(services) >= 2:
            alerts.append({
                "type": "port_scan",
                "source_ip": ip,
                "services_hit": sorted(services),
                "service_count": len(services),
            })

    return alerts


def get_top_credentials(events: list[HoneypotEvent], limit: int = 10) -> list[dict]:
    """Return most commonly attempted username/password combinations."""
    cred_counter: Counter = Counter()
    for ev in events:
        if ev.event_type == "auth_attempt":
            user = ev.data.get("username", "")
            pwd = ev.data.get("password", "")
            if user:
                cred_counter[(user, pwd)] += 1

    return [
        {"username": user, "password": pwd, "count": count}
        for (user, pwd), count in cred_counter.most_common(limit)
    ]


def get_top_paths(events: list[HoneypotEvent], limit: int = 10) -> list[dict]:
    """Return most commonly requested HTTP paths."""
    path_counter: Counter = Counter()
    for ev in events:
        if ev.event_type == "http_request" and "path" in ev.data:
            path_counter[ev.data["path"]] += 1

    return [
        {"path": path, "count": count}
        for path, count in path_counter.most_common(limit)
    ]
