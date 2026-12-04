"""Command-line interface for honeypot-logger."""

from __future__ import annotations

import argparse
import logging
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
from honeypot_logger.ioc_exporter import export_csv, export_stix
from honeypot_logger.reporter import generate_report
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
        print(
            f"  {p.source_ip}: score={p.threat_score}/100 "
            f"events={p.total_events} services={','.join(p.services_targeted)}"
        )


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


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="honeypot",
        description="Lightweight honeypot with IOC export and analysis",
    )
    parser.add_argument("--db", default=None, help="Database path")
    parser.add_argument("-o", "--output", default="./output", help="Output directory")
    parser.add_argument("-v", "--verbose", action="store_true")

    sub = parser.add_subparsers(dest="command")

    start_p = sub.add_parser("start", help="Start honeypot services")
    start_p.add_argument("--services", default="ssh,http,smb", help="Comma-separated service list")

    analyze_p = sub.add_parser("analyze", help="Analyze captured events")
    analyze_p.add_argument("--threshold", type=int, default=5, help="Brute force threshold")

    export_p = sub.add_parser("export", help="Export attacker IOCs")
    export_p.add_argument("--format", choices=["stix", "csv", "all"], default="all")

    sub.add_parser("report", help="Generate HTML activity report")

    clear_p = sub.add_parser("clear", help="Clear stored events")
    clear_p.add_argument("--service", help="Clear events for a specific service")

    args = parser.parse_args()

    if args.verbose:
        logging.basicConfig(level=logging.DEBUG)
    else:
        logging.basicConfig(level=logging.INFO)

    commands = {
        "start": cmd_start,
        "analyze": cmd_analyze,
        "export": cmd_export,
        "report": cmd_report,
        "clear": cmd_clear,
    }

    if args.command in commands:
        commands[args.command](args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
