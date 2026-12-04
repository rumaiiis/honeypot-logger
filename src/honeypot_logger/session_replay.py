"""Session replay -- reconstructs attacker sessions into readable sequences."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import timedelta

from honeypot_logger.models import HoneypotEvent, Session


@dataclass
class SessionAction:
    timestamp_offset: float
    action_type: str
    detail: str
    raw_data: dict = field(default_factory=dict)


@dataclass
class SessionReplay:
    session_id: str
    source_ip: str
    service: str
    duration_seconds: float
    actions: list[SessionAction]
    threat_indicators: list[str]
    complexity_score: int


@dataclass
class ReplayReport:
    total_sessions: int
    avg_duration: float
    service_breakdown: dict[str, int]
    top_sessions: list[SessionReplay]
    automated_ratio: float


SSH_RECON_COMMANDS = {
    "whoami", "id", "uname", "hostname", "ifconfig", "ip addr",
    "cat /etc/passwd", "cat /etc/shadow", "ls /root",
    "netstat", "ss -tlnp", "ps aux", "w", "last",
}

SSH_ESCALATION_COMMANDS = {
    "sudo", "su ", "chmod 777", "chmod +s", "chown root",
    "wget", "curl", "nc ", "ncat", "python -c",
}

HTTP_SCAN_PATHS = {
    "/.env", "/.git/config", "/wp-login.php", "/wp-admin",
    "/phpmyadmin", "/admin", "/config.json", "/backup",
    "/server-status", "/.htpasswd", "/robots.txt",
}


def _classify_ssh_action(event: HoneypotEvent) -> SessionAction:
    data = event.data
    action_type = "unknown"
    detail = ""

    if event.event_type == "auth_attempt":
        username = data.get("username", "?")
        action_type = "authentication"
        detail = f"Login attempt as '{username}'"

    elif event.event_type == "command":
        cmd = data.get("command", "")
        detail = f"Command: {cmd}"
        cmd_lower = cmd.lower().strip()

        if any(r in cmd_lower for r in SSH_RECON_COMMANDS):
            action_type = "reconnaissance"
        elif any(e in cmd_lower for e in SSH_ESCALATION_COMMANDS):
            action_type = "escalation"
        else:
            action_type = "execution"

    elif event.event_type == "session_start":
        action_type = "connection"
        detail = "Session opened"

    elif event.event_type == "session_end":
        action_type = "disconnect"
        detail = "Session closed"

    else:
        action_type = event.event_type
        detail = str(data)[:100]

    return SessionAction(
        timestamp_offset=0.0,
        action_type=action_type,
        detail=detail,
        raw_data=data,
    )


def _classify_http_action(event: HoneypotEvent) -> SessionAction:
    data = event.data
    method = data.get("method", "GET")
    path = data.get("path", "/")
    status = data.get("status", 0)

    if path.lower() in HTTP_SCAN_PATHS:
        action_type = "scan"
    elif data.get("payload"):
        action_type = "exploit_attempt"
    elif method in ("POST", "PUT"):
        action_type = "injection"
    else:
        action_type = "request"

    detail = f"{method} {path} -> {status}"
    if data.get("payload"):
        payload_preview = str(data["payload"])[:60]
        detail += f" [payload: {payload_preview}]"

    return SessionAction(
        timestamp_offset=0.0,
        action_type=action_type,
        detail=detail,
        raw_data=data,
    )


def _classify_smb_action(event: HoneypotEvent) -> SessionAction:
    data = event.data
    action_type = event.event_type
    share = data.get("share", "")
    file_path = data.get("path", "")

    if event.event_type == "auth_attempt":
        detail = f"SMB auth as '{data.get('username', '?')}'"
    elif event.event_type == "tree_connect":
        detail = f"Connected to share: {share}"
        action_type = "enumeration"
    elif event.event_type == "file_access":
        detail = f"File access: {file_path}"
        action_type = "file_access"
    else:
        detail = str(data)[:100]

    return SessionAction(
        timestamp_offset=0.0,
        action_type=action_type,
        detail=detail,
        raw_data=data,
    )


def _compute_threat_indicators(actions: list[SessionAction]) -> list[str]:
    indicators = []
    action_types = [a.action_type for a in actions]

    if action_types.count("authentication") >= 5:
        indicators.append("brute_force")
    if "escalation" in action_types:
        indicators.append("privilege_escalation_attempt")
    if "exploit_attempt" in action_types:
        indicators.append("active_exploitation")
    if action_types.count("scan") >= 3:
        indicators.append("vulnerability_scanning")
    if "reconnaissance" in action_types:
        indicators.append("system_enumeration")
    if action_types.count("file_access") >= 3:
        indicators.append("data_access")

    return indicators


def _complexity_score(actions: list[SessionAction]) -> int:
    score = 0
    types = set(a.action_type for a in actions)

    score += len(actions) * 2
    score += len(types) * 5

    if "escalation" in types:
        score += 20
    if "exploit_attempt" in types:
        score += 25
    if "reconnaissance" in types:
        score += 10

    return min(score, 100)


def replay_sessions(events: list[HoneypotEvent]) -> ReplayReport:
    by_session: dict[str, list[HoneypotEvent]] = defaultdict(list)
    for e in events:
        by_session[e.session_id].append(e)

    replays = []
    service_counts: dict[str, int] = defaultdict(int)
    automated_count = 0

    for session_id, session_events in by_session.items():
        session_events.sort(key=lambda e: e.timestamp)
        if not session_events:
            continue

        service = session_events[0].service
        service_counts[service] += 1

        start_time = session_events[0].timestamp
        end_time = session_events[-1].timestamp
        duration = (end_time - start_time).total_seconds()

        actions = []
        for event in session_events:
            offset = (event.timestamp - start_time).total_seconds()

            if service == "ssh":
                action = _classify_ssh_action(event)
            elif service == "http":
                action = _classify_http_action(event)
            elif service == "smb":
                action = _classify_smb_action(event)
            else:
                action = SessionAction(
                    timestamp_offset=offset,
                    action_type=event.event_type,
                    detail=str(event.data)[:100],
                )

            action.timestamp_offset = offset
            actions.append(action)

        threat_indicators = _compute_threat_indicators(actions)
        complexity = _complexity_score(actions)

        if duration < 2.0 and len(actions) > 5:
            automated_count += 1

        replays.append(SessionReplay(
            session_id=session_id,
            source_ip=session_events[0].source_ip,
            service=service,
            duration_seconds=duration,
            actions=actions,
            threat_indicators=threat_indicators,
            complexity_score=complexity,
        ))

    replays.sort(key=lambda r: r.complexity_score, reverse=True)

    durations = [r.duration_seconds for r in replays]
    avg_dur = sum(durations) / max(len(durations), 1)

    return ReplayReport(
        total_sessions=len(replays),
        avg_duration=avg_dur,
        service_breakdown=dict(service_counts),
        top_sessions=replays[:20],
        automated_ratio=automated_count / max(len(replays), 1),
    )


def print_replay_report(report: ReplayReport) -> None:
    print("=" * 70)
    print("  SESSION REPLAY ANALYSIS")
    print("=" * 70)
    print(f"  Total sessions: {report.total_sessions}")
    print(f"  Avg duration: {report.avg_duration:.1f}s")
    print(f"  Automated ratio: {report.automated_ratio:.0%}")

    if report.service_breakdown:
        print(f"\n  Service breakdown:")
        for svc, count in report.service_breakdown.items():
            print(f"    {svc}: {count} sessions")

    for replay in report.top_sessions[:5]:
        print(f"\n  Session {replay.session_id} ({replay.service})")
        print(f"    Source: {replay.source_ip} | Duration: {replay.duration_seconds:.1f}s")
        print(f"    Complexity: {replay.complexity_score}/100")
        if replay.threat_indicators:
            print(f"    Threats: {', '.join(replay.threat_indicators)}")
        print(f"    Actions:")
        for action in replay.actions[:10]:
            print(f"      +{action.timestamp_offset:6.1f}s [{action.action_type}] {action.detail}")

    print("=" * 70)
