"""Credential capture analysis -- identifies password patterns, reuse, and spray attacks."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import timedelta

from honeypot_logger.models import AttackerProfile, HoneypotEvent


@dataclass
class CredentialPattern:
    pattern_type: str
    description: str
    examples: list[str]
    count: int
    risk_level: str


@dataclass
class SprayDetection:
    username: str
    source_ips: list[str]
    attempt_count: int
    time_span_seconds: float
    is_spray: bool


@dataclass
class CredentialReport:
    total_attempts: int
    unique_usernames: int
    unique_passwords: int
    top_usernames: list[tuple[str, int]]
    top_passwords: list[tuple[str, int]]
    patterns: list[CredentialPattern]
    spray_detections: list[SprayDetection]
    reuse_clusters: list[tuple[str, list[str]]]


WEAK_PATTERNS = [
    ("numeric_only", r"^\d+$", "Numeric-only password"),
    ("default_creds", None, "Default/factory credentials"),
    ("keyboard_walk", None, "Keyboard walk pattern"),
    ("empty", None, "Empty or blank password"),
]

DEFAULT_CREDS = {
    ("admin", "admin"), ("root", "root"), ("admin", "password"),
    ("admin", "123456"), ("root", "toor"), ("guest", "guest"),
    ("admin", "admin123"), ("user", "user"), ("test", "test"),
    ("oracle", "oracle"), ("postgres", "postgres"), ("mysql", "mysql"),
}

KEYBOARD_WALKS = {
    "qwerty", "qweasd", "asdfgh", "zxcvbn", "1qaz2wsx",
    "!@#$%", "qazwsx", "1234qwer",
}


def _extract_credentials(profiles: list[AttackerProfile]) -> list[dict]:
    all_creds = []
    for p in profiles:
        for cred in p.credentials_attempted:
            all_creds.append({
                "username": cred.get("username", ""),
                "password": cred.get("password", ""),
                "source_ip": p.source_ip,
                "first_seen": p.first_seen,
                "last_seen": p.last_seen,
            })
    return all_creds


def _detect_patterns(creds: list[dict]) -> list[CredentialPattern]:
    patterns = []

    passwords = [c["password"] for c in creds if c["password"]]
    password_counter = Counter(passwords)

    empty_count = sum(1 for c in creds if not c["password"] or c["password"].isspace())
    if empty_count > 0:
        patterns.append(CredentialPattern(
            pattern_type="empty_password",
            description="Empty or blank password attempts",
            examples=["(blank)"],
            count=empty_count,
            risk_level="low",
        ))

    numeric = [p for p in passwords if p.isdigit()]
    if len(numeric) >= 3:
        patterns.append(CredentialPattern(
            pattern_type="numeric_only",
            description="Numeric-only passwords suggesting PIN brute force",
            examples=list(set(numeric))[:5],
            count=len(numeric),
            risk_level="medium",
        ))

    default_hits = []
    for c in creds:
        pair = (c["username"].lower(), c["password"].lower())
        if pair in DEFAULT_CREDS:
            default_hits.append(f"{c['username']}:{c['password']}")
    if default_hits:
        patterns.append(CredentialPattern(
            pattern_type="default_credentials",
            description="Known default credential pairs attempted",
            examples=list(set(default_hits))[:5],
            count=len(default_hits),
            risk_level="high",
        ))

    keyboard_hits = [p for p in passwords if p.lower() in KEYBOARD_WALKS]
    if keyboard_hits:
        patterns.append(CredentialPattern(
            pattern_type="keyboard_walk",
            description="Keyboard walk patterns indicating dictionary attack",
            examples=list(set(keyboard_hits))[:5],
            count=len(keyboard_hits),
            risk_level="medium",
        ))

    reused = [(pw, count) for pw, count in password_counter.items() if count >= 3]
    if reused:
        patterns.append(CredentialPattern(
            pattern_type="password_reuse",
            description="Same password tried across multiple attempts",
            examples=[f"{pw} ({count}x)" for pw, count in reused[:5]],
            count=sum(c for _, c in reused),
            risk_level="medium",
        ))

    return patterns


def _detect_sprays(creds: list[dict]) -> list[SprayDetection]:
    by_username: dict[str, list[dict]] = defaultdict(list)
    for c in creds:
        if c["username"]:
            by_username[c["username"].lower()].append(c)

    sprays = []
    for username, attempts in by_username.items():
        source_ips = list(set(c["source_ip"] for c in attempts))
        is_spray = len(source_ips) >= 3

        timestamps = [c["first_seen"] for c in attempts]
        if len(timestamps) >= 2:
            span = (max(timestamps) - min(timestamps)).total_seconds()
        else:
            span = 0.0

        sprays.append(SprayDetection(
            username=username,
            source_ips=source_ips,
            attempt_count=len(attempts),
            time_span_seconds=span,
            is_spray=is_spray,
        ))

    sprays.sort(key=lambda s: len(s.source_ips), reverse=True)
    return sprays


def _find_reuse_clusters(creds: list[dict]) -> list[tuple[str, list[str]]]:
    pw_to_ips: dict[str, set[str]] = defaultdict(set)
    for c in creds:
        if c["password"]:
            pw_to_ips[c["password"]].add(c["source_ip"])

    clusters = [
        (pw, sorted(ips))
        for pw, ips in pw_to_ips.items()
        if len(ips) >= 2
    ]
    clusters.sort(key=lambda x: len(x[1]), reverse=True)
    return clusters


def analyze_credentials(profiles: list[AttackerProfile]) -> CredentialReport:
    creds = _extract_credentials(profiles)
    if not creds:
        return CredentialReport(
            total_attempts=0,
            unique_usernames=0,
            unique_passwords=0,
            top_usernames=[],
            top_passwords=[],
            patterns=[],
            spray_detections=[],
            reuse_clusters=[],
        )

    usernames = Counter(c["username"] for c in creds if c["username"])
    passwords = Counter(c["password"] for c in creds if c["password"])

    return CredentialReport(
        total_attempts=len(creds),
        unique_usernames=len(usernames),
        unique_passwords=len(passwords),
        top_usernames=usernames.most_common(10),
        top_passwords=passwords.most_common(10),
        patterns=_detect_patterns(creds),
        spray_detections=_detect_sprays(creds),
        reuse_clusters=_find_reuse_clusters(creds),
    )


def print_credential_report(report: CredentialReport) -> None:
    print("=" * 60)
    print("  CREDENTIAL CAPTURE ANALYSIS")
    print("=" * 60)
    print(f"  Total attempts: {report.total_attempts}")
    print(f"  Unique usernames: {report.unique_usernames}")
    print(f"  Unique passwords: {report.unique_passwords}")

    if report.top_usernames:
        print(f"\n  Top usernames:")
        for name, count in report.top_usernames[:5]:
            print(f"    {name}: {count}x")

    if report.top_passwords:
        print(f"\n  Top passwords:")
        for pw, count in report.top_passwords[:5]:
            masked = pw[:2] + "*" * max(len(pw) - 2, 0)
            print(f"    {masked}: {count}x")

    if report.patterns:
        print(f"\n  Patterns detected:")
        for p in report.patterns:
            print(f"    [{p.risk_level.upper()}] {p.pattern_type}: {p.description} ({p.count}x)")

    sprays = [s for s in report.spray_detections if s.is_spray]
    if sprays:
        print(f"\n  Password spray detections:")
        for s in sprays[:5]:
            print(f"    Username '{s.username}': {len(s.source_ips)} sources, {s.attempt_count} attempts")

    if report.reuse_clusters:
        print(f"\n  Cross-source password reuse:")
        for pw, ips in report.reuse_clusters[:5]:
            masked = pw[:2] + "*" * max(len(pw) - 2, 0)
            print(f"    '{masked}' used by {len(ips)} source(s)")

    print("=" * 60)
