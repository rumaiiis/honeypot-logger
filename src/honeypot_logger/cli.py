"""Command-line interface for honeypot-logger."""

from __future__ import annotations

import argparse
import logging
import random
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from honeypot_logger.analyzer import (
    build_attacker_profiles,
    detect_brute_force,
    detect_scanning,
    get_top_credentials,
    get_top_paths,
)
from honeypot_logger.config import HoneypotConfig
from honeypot_logger.credential_analyzer import analyze_credentials, print_credential_report
from honeypot_logger.fingerprint import classify_attacker, cluster_by_behavior, format_cluster_summary
from honeypot_logger.geo import lookup_profiles, build_origin_map_svg
from honeypot_logger.ioc_exporter import export_csv, export_stix
from honeypot_logger.models import AttackerProfile
from honeypot_logger.reporter import generate_report
from honeypot_logger.session_replay import replay_sessions, print_replay_report
from honeypot_logger.storage import EventStore


def _get_store(args: argparse.Namespace) -> EventStore:
    return EventStore(db_path=args.db)


def cmd_start(args: argparse.Namespace) -> None:
    """Start honeypot services."""
    services = [s.strip() for s in args.services.split(",")]
    config = HoneypotConfig.from_services(services)

    print(f"Honeypot starting with services: {', '.join(config.get_enabled_services())}")
    for svc in config.get_enabled_services():
        if svc == "ssh":
            print(f"  SSH on port {config.ssh.port} (banner: {config.ssh.banner})")
        elif svc == "http":
            print(f"  HTTP on port {config.http.port} (server: {config.http.server_header})")
        elif svc == "smb":
            print(f"  SMB on port {config.smb.port} (hostname: {config.smb.hostname})")

    print("\nHoneypot ready. Press Ctrl+C to stop.")
    print("(Network listeners not active in this version -- use the API to record events)")


def cmd_analyze(args: argparse.Namespace) -> None:
    """Analyze captured honeypot events."""
    store = _get_store(args)
    events = store.get_events(limit=10000)
    store.close()

    if not events:
        print("No events found. Run honeypot first or import events.")
        return

    profiles = build_attacker_profiles(events)
    brute_force = detect_brute_force(events, threshold=args.threshold)
    scanners = detect_scanning(events)
    top_creds = get_top_credentials(events)
    top_paths = get_top_paths(events)

    print(f"Total events: {len(events)}")
    print(f"Unique attackers: {len(profiles)}")
    print()

    if brute_force:
        print(f"Brute force detected ({len(brute_force)} sources):")
        for alert in brute_force[:5]:
            print(f"  {alert['source_ip']}: {alert['attempts']} attempts ({alert['service']})")
        print()

    if scanners:
        print(f"Port scanning detected ({len(scanners)} sources):")
        for alert in scanners[:5]:
            print(f"  {alert['source_ip']}: {', '.join(alert['services_hit'])}")
        print()

    if top_creds:
        print("Top credentials attempted:")
        for cred in top_creds[:5]:
            print(f"  {cred['username']}:{cred['password']} ({cred['count']}x)")
        print()

    if top_paths:
        print("Top HTTP paths:")
        for p in top_paths[:5]:
            print(f"  {p['path']} ({p['count']}x)")
        print()

    print("Top attackers by threat score:")
    for p in profiles[:10]:
        label = classify_attacker(p)
        geo = lookup_profiles([p])[p.source_ip]
        print(
            f"  {p.source_ip} ({geo.country_code}/{geo.city}): "
            f"score={p.threat_score}/100 type={label.primary} "
            f"events={p.total_events} services={','.join(p.services_targeted)}"
        )

    print()
    clusters = cluster_by_behavior(profiles)
    print(format_cluster_summary(clusters))


def cmd_export(args: argparse.Namespace) -> None:
    """Export attacker IOCs."""
    store = _get_store(args)
    events = store.get_events(limit=10000)
    store.close()

    if not events:
        print("No events found.")
        return

    profiles = build_attacker_profiles(events)
    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)

    if args.format == "stix":
        path = export_stix(profiles, str(output_dir / "honeypot-iocs.stix.json"))
        print(f"STIX 2.1 bundle: {path} ({len(profiles)} indicators)")
    elif args.format == "csv":
        path = export_csv(profiles, str(output_dir / "honeypot-iocs.csv"))
        print(f"CSV: {path} ({len(profiles)} indicators)")
    else:
        for fmt, name in [("stix", "honeypot-iocs.stix.json"), ("csv", "honeypot-iocs.csv")]:
            if fmt == "stix":
                p = export_stix(profiles, str(output_dir / name))
            else:
                p = export_csv(profiles, str(output_dir / name))
            print(f"  {p}")


def cmd_report(args: argparse.Namespace) -> None:
    """Generate HTML activity report."""
    store = _get_store(args)
    events = store.get_events(limit=10000)
    stats = store.get_service_stats()
    store.close()

    if not events:
        print("No events found.")
        return

    profiles = build_attacker_profiles(events)
    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)

    path = generate_report(
        profiles=profiles,
        total_events=len(events),
        services_active=len(stats),
        output_path=str(output_dir / "honeypot-report.html"),
    )
    print(f"HTML report: {path}")


def cmd_clear(args: argparse.Namespace) -> None:
    """Clear stored events."""
    store = _get_store(args)
    if args.service:
        count = store.clear_events(service=args.service)
        print(f"Cleared {count} events from {args.service}")
    else:
        count = store.clear_events()
        print(f"Cleared {count} events")
    store.close()


def _build_demo_data() -> list[AttackerProfile]:
    """Build synthetic attacker profiles for demonstration purposes.

    Uses RFC 5737 documentation IP ranges only (192.0.2.0/24,
    198.51.100.0/24, 203.0.113.0/24). Returns 7 profiles with
    threat scores spanning roughly 20 to 70.
    """
    random.seed(42)
    base_time = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0) - timedelta(hours=6)

    common_usernames = ["admin", "root", "test", "oracle", "ubuntu", "guest", "deploy", "postgres", "mysql", "ftpuser"]
    common_passwords = ["123456", "password", "admin", "root", "letmein", "changeme", "qwerty", "test123", "welcome1", "P@ssw0rd"]

    def _make_creds(count: int) -> list[dict]:
        pairs = []
        for i in range(count):
            pairs.append({
                "username": common_usernames[i % len(common_usernames)],
                "password": common_passwords[i % len(common_passwords)],
            })
        return pairs

    def _rand_time(offset_hours_min: float, offset_hours_max: float) -> datetime:
        offset = random.uniform(offset_hours_min, offset_hours_max)
        return base_time + timedelta(hours=offset)

    profiles = [
        # 1. Aggressive scanner and brute forcer with payloads. Score: 70
        AttackerProfile(
            source_ip="192.0.2.17",
            first_seen=_rand_time(0.0, 0.5),
            last_seen=_rand_time(5.0, 6.0),
            total_events=34,
            services_targeted=["ssh", "http", "smb"],
            sessions=["s001", "s002", "s003", "s004"],
            credentials_attempted=_make_creds(10),
            paths_requested=["/admin", "/wp-login.php", "/.env", "/phpmyadmin", "/config.json"],
            user_agents=["Mozilla/5.0 (compatible; scanner/1.0)"],
            payloads=["<?php system($_GET['cmd']); ?>", "() { :; }; /bin/bash -c 'cat /etc/passwd'"],
        ),
        # 2. Brute forcer with payloads, two services. Score: 59
        AttackerProfile(
            source_ip="198.51.100.44",
            first_seen=_rand_time(0.5, 1.0),
            last_seen=_rand_time(4.5, 5.5),
            total_events=18,
            services_targeted=["ssh", "http"],
            sessions=["s005", "s006", "s007"],
            credentials_attempted=_make_creds(8),
            paths_requested=["/login", "/api/v1/token", "/shell"],
            user_agents=["python-requests/2.28.1"],
            payloads=["'; DROP TABLE users; --"],
        ),
        # 3. HTTP scanner with payloads. Score: 47
        AttackerProfile(
            source_ip="192.0.2.55",
            first_seen=_rand_time(1.0, 1.5),
            last_seen=_rand_time(3.5, 4.5),
            total_events=14,
            services_targeted=["http", "smb"],
            sessions=["s008", "s009"],
            credentials_attempted=_make_creds(4),
            paths_requested=["/robots.txt", "/sitemap.xml", "/backup.zip", "/wp-config.php"],
            user_agents=["Googlebot/2.1 (compatible)"],
            payloads=["<script>alert(1)</script>"],
        ),
        # 4. SSH brute forcer, single service. Score: 40
        AttackerProfile(
            source_ip="203.0.113.7",
            first_seen=_rand_time(1.5, 2.0),
            last_seen=_rand_time(4.0, 5.0),
            total_events=15,
            services_targeted=["ssh"],
            sessions=["s010", "s011"],
            credentials_attempted=_make_creds(10),
            paths_requested=[],
            user_agents=[],
            payloads=[],
        ),
        # 5. Multi-service scanner. Score: 34
        AttackerProfile(
            source_ip="192.0.2.203",
            first_seen=_rand_time(2.0, 2.5),
            last_seen=_rand_time(3.5, 4.5),
            total_events=12,
            services_targeted=["http", "smb"],
            sessions=["s012", "s013"],
            credentials_attempted=_make_creds(6),
            paths_requested=["/index.html", "/server-status"],
            user_agents=["curl/7.88.0"],
            payloads=[],
        ),
        # 6. Light SSH brute forcer. Score: 25
        AttackerProfile(
            source_ip="198.51.100.88",
            first_seen=_rand_time(3.0, 3.5),
            last_seen=_rand_time(5.0, 5.5),
            total_events=10,
            services_targeted=["ssh"],
            sessions=["s014"],
            credentials_attempted=_make_creds(5),
            paths_requested=[],
            user_agents=[],
            payloads=[],
        ),
        # 7. Light reconnaissance. Score: 20
        AttackerProfile(
            source_ip="203.0.113.191",
            first_seen=_rand_time(4.0, 4.5),
            last_seen=_rand_time(5.5, 6.0),
            total_events=6,
            services_targeted=["http", "ssh"],
            sessions=["s015"],
            credentials_attempted=_make_creds(2),
            paths_requested=["/"],
            user_agents=["Mozilla/5.0"],
            payloads=[],
        ),
    ]

    # Sort by threat score descending, matching the report's display order
    profiles.sort(key=lambda p: p.threat_score, reverse=True)
    return profiles


def cmd_profile(args: argparse.Namespace) -> None:
    """Generate threat actor profiles with behavior clustering and geo."""
    import json as _json

    store = _get_store(args)
    events = store.get_events(limit=10000)
    store.close()

    if not events:
        print("No events found.")
        return

    profiles = build_attacker_profiles(events)
    geo_map = lookup_profiles(profiles)
    clusters = cluster_by_behavior(profiles)

    if args.format == "json":
        output_dir = Path(args.output)
        output_dir.mkdir(parents=True, exist_ok=True)
        data = []
        for p in profiles:
            label = classify_attacker(p)
            geo = geo_map[p.source_ip]
            data.append({
                "ip": p.source_ip,
                "behavior": label.primary,
                "confidence": label.confidence,
                "tags": label.tags,
                "threat_score": p.threat_score,
                "country": geo.country_code,
                "city": geo.city,
                "total_events": p.total_events,
                "services": p.services_targeted,
            })
        out_path = output_dir / "threat-actors.json"
        out_path.write_text(_json.dumps(data, indent=2), encoding="utf-8")
        print(f"Threat actor profiles: {out_path}")
    else:
        print(format_cluster_summary(clusters))
        print()
        for p in profiles:
            label = classify_attacker(p)
            geo = geo_map[p.source_ip]
            print(
                f"  {p.source_ip} | {geo.country_name} ({geo.city}) | "
                f"type={label.primary} score={p.threat_score} | "
                f"tags: {', '.join(label.tags) or 'none'}"
            )


def cmd_demo(args: argparse.Namespace) -> None:
    """Generate a demo HTML report from synthetic honeypot data."""
    profiles = _build_demo_data()
    total_events = sum(p.total_events for p in profiles)
    services = {svc for p in profiles for svc in p.services_targeted}

    geo_map = lookup_profiles(profiles)
    geo_locations = list(geo_map.values())
    origin_map_svg = build_origin_map_svg(geo_locations)

    clusters = cluster_by_behavior(profiles)
    behavior_labels = {p.source_ip: classify_attacker(p) for p in profiles}

    output_path = str(Path("demo-report.html").resolve())
    path = generate_report(
        profiles=profiles,
        total_events=total_events,
        services_active=len(services),
        output_path=output_path,
        period="Demo data, 6-hour synthetic window",
        origin_map_svg=origin_map_svg,
        geo_map=geo_map,
        behavior_labels=behavior_labels,
    )
    print(f"Demo report generated: {path}")


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="honeypot",
        description="Lightweight honeypot with SSH/HTTP/SMB simulation, attacker profiling, and IOC export.",
        epilog="""examples:
  honeypot start                             Start all listeners (SSH, HTTP, SMB)
  honeypot start --services ssh,http         Start SSH and HTTP listeners only
  honeypot analyze                           Profile attackers from captured events
  honeypot analyze --threshold 10            Set brute-force detection threshold
  honeypot export --format stix -o ./iocs    Export IOCs as STIX 2.1 bundle
  honeypot export --format csv -o ./iocs     Export attacker IOCs as CSV
  honeypot report -o ./reports               Generate HTML activity report
  honeypot clear --service ssh               Wipe SSH events only
  honeypot --demo                            Generate report from synthetic data""",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--db", default=None, help="SQLite database path (default: auto)")
    parser.add_argument("-o", "--output", default="./output", help="Output directory for reports and exports")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging")
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Generate an HTML report from synthetic honeypot data (demo-report.html)",
    )

    sub = parser.add_subparsers(dest="command")

    start_p = sub.add_parser("start", help="Start honeypot services")
    start_p.add_argument("--services", default="ssh,http,smb", help="Comma-separated list (default: ssh,http,smb)")

    analyze_p = sub.add_parser("analyze", help="Profile attackers and detect patterns")
    analyze_p.add_argument("--threshold", type=int, default=5, help="Min failed attempts for brute force (default: 5)")

    export_p = sub.add_parser("export", help="Export attacker IOCs as STIX 2.1 or CSV")
    export_p.add_argument("--format", choices=["stix", "csv", "all"], default="all", help="Export format (default: all)")

    sub.add_parser("report", help="Generate HTML activity report with charts")

    profile_p = sub.add_parser("profile", help="Generate threat actor profiles with behavior clustering")
    profile_p.add_argument("--format", "-f", choices=["text", "json"], default="text", help="Output format")
    profile_p.add_argument("-o", "--output", default="./output", help="Output directory")

    cred_p = sub.add_parser("credentials", help="Analyze captured credentials for patterns and spray attacks")

    replay_p = sub.add_parser("replay", help="Reconstruct attacker sessions into action sequences")
    replay_p.add_argument("--top", type=int, default=5, help="Number of top sessions to show (default: 5)")

    clear_p = sub.add_parser("clear", help="Clear stored events from database")
    clear_p.add_argument("--service", help="Clear only events for this service")

    args = parser.parse_args()

    if args.verbose:
        logging.basicConfig(level=logging.DEBUG)
    else:
        logging.basicConfig(level=logging.INFO)

    if args.demo:
        cmd_demo(args)
        return

    commands = {
        "start": cmd_start,
        "analyze": cmd_analyze,
        "export": cmd_export,
        "report": cmd_report,
        "profile": cmd_profile,
        "credentials": cmd_credentials,
        "replay": cmd_replay,
        "clear": cmd_clear,
    }

    if args.command in commands:
        commands[args.command](args)
    else:
        parser.print_help()


def cmd_credentials(args: argparse.Namespace) -> None:
    """Analyze captured credentials for patterns and spray attacks."""
    store = _get_store(args)
    events = store.get_events(limit=10000)
    store.close()

    if not events:
        print("No events found.")
        return

    profiles = build_attacker_profiles(events)
    cred_report = analyze_credentials(profiles)
    print_credential_report(cred_report)


def cmd_replay(args: argparse.Namespace) -> None:
    """Reconstruct attacker sessions into readable action sequences."""
    store = _get_store(args)
    events = store.get_events(limit=10000)
    store.close()

    if not events:
        print("No events found.")
        return

    replay_report = replay_sessions(events)
    print_replay_report(replay_report)


if __name__ == "__main__":
    main()
