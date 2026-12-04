"""Attacker fingerprinting and behavior clustering.

Groups attackers by observed behavior patterns:
- Scanner: hits multiple services, low event count per service
- Brute forcer: high auth attempt count, single service focus
- Exploiter: delivers payloads or accesses known exploit paths
- Recon: low event count, diverse path requests, no payloads
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from honeypot_logger.models import AttackerProfile


EXPLOIT_PATHS = {
    "/.env", "/wp-config.php", "/config.json", "/backup.zip",
    "/phpmyadmin", "/shell", "/.git/config", "/debug/pprof",
    "/actuator", "/server-status", "/wp-admin",
}


@dataclass
class BehaviorLabel:
    """Classification of an attacker's primary behavior."""
    primary: str  # scanner, brute_forcer, exploiter, recon
    confidence: float  # 0.0 to 1.0
    tags: list[str] = field(default_factory=list)
    description: str = ""


def classify_attacker(profile: AttackerProfile) -> BehaviorLabel:
    """Classify an attacker based on observed behavior patterns."""
    tags = []
    scores = {"scanner": 0.0, "brute_forcer": 0.0, "exploiter": 0.0, "recon": 0.0}

    if len(profile.services_targeted) >= 2:
        scores["scanner"] += 0.4
        tags.append("multi-service")

    if len(profile.services_targeted) >= 3:
        scores["scanner"] += 0.2

    if len(profile.credentials_attempted) >= 5:
        scores["brute_forcer"] += 0.5
        tags.append("credential-spray")
    elif len(profile.credentials_attempted) >= 3:
        scores["brute_forcer"] += 0.3

    if profile.payloads:
        scores["exploiter"] += 0.5
        tags.append("payload-delivery")
        if any("system(" in p or "exec(" in p for p in profile.payloads):
            scores["exploiter"] += 0.2
            tags.append("rce-attempt")
        if any("DROP" in p or "UNION" in p for p in profile.payloads):
            scores["exploiter"] += 0.1
            tags.append("sqli")
        if any("<script" in p.lower() for p in profile.payloads):
            tags.append("xss")

    exploit_hits = set(profile.paths_requested) & EXPLOIT_PATHS
    if exploit_hits:
        scores["exploiter"] += 0.2 * min(len(exploit_hits), 3)
        tags.append("exploit-path-enum")

    if profile.total_events <= 10 and not profile.payloads:
        scores["recon"] += 0.3
        if len(profile.paths_requested) > 3:
            scores["recon"] += 0.2
            tags.append("path-discovery")

    primary = max(scores, key=scores.get)
    confidence = scores[primary]
    confidence = min(confidence, 1.0)

    descriptions = {
        "scanner": "Port/service scanning across multiple protocols",
        "brute_forcer": "Credential brute force or password spray",
        "exploiter": "Active exploitation with payload delivery",
        "recon": "Lightweight reconnaissance and fingerprinting",
    }

    return BehaviorLabel(
        primary=primary,
        confidence=round(confidence, 2),
        tags=sorted(set(tags)),
        description=descriptions.get(primary, ""),
    )


@dataclass
class ThreatActorCluster:
    """A group of attacker profiles sharing behavior patterns."""
    behavior_type: str
    profiles: list[AttackerProfile]
    avg_threat_score: float
    total_events: int
    common_tags: list[str]


def cluster_by_behavior(profiles: list[AttackerProfile]) -> list[ThreatActorCluster]:
    """Group attacker profiles into behavior clusters."""
    from collections import Counter, defaultdict

    clusters: defaultdict[str, list[tuple[AttackerProfile, BehaviorLabel]]] = defaultdict(list)
    for p in profiles:
        label = classify_attacker(p)
        clusters[label.primary].append((p, label))

    result = []
    for behavior, members in clusters.items():
        member_profiles = [m[0] for m in members]
        all_tags: Counter = Counter()
        for _, label in members:
            all_tags.update(label.tags)

        total_events = sum(p.total_events for p in member_profiles)
        avg_score = sum(p.threat_score for p in member_profiles) / len(member_profiles)

        result.append(ThreatActorCluster(
            behavior_type=behavior,
            profiles=member_profiles,
            avg_threat_score=round(avg_score, 1),
            total_events=total_events,
            common_tags=[tag for tag, _ in all_tags.most_common(5)],
        ))

    result.sort(key=lambda c: c.avg_threat_score, reverse=True)
    return result


def format_cluster_summary(clusters: list[ThreatActorCluster]) -> str:
    """Format behavior clusters as a text summary."""
    if not clusters:
        return "No attacker clusters identified."

    lines = ["Attacker Behavior Clusters", "=" * 40]
    for cluster in clusters:
        ips = [p.source_ip for p in cluster.profiles]
        lines.extend([
            "",
            f"  {cluster.behavior_type.upper()} ({len(cluster.profiles)} actors)",
            f"  Avg threat score: {cluster.avg_threat_score}/100",
            f"  Total events: {cluster.total_events}",
            f"  Tags: {', '.join(cluster.common_tags)}",
            f"  IPs: {', '.join(ips[:5])}{'...' if len(ips) > 5 else ''}",
        ])

    return "\n".join(lines)
