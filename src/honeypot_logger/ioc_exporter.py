"""Export honeypot attacker indicators as STIX 2.1 or CSV."""

from __future__ import annotations

import csv
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from honeypot_logger.models import AttackerProfile, HoneypotEvent


def export_stix(
    profiles: list[AttackerProfile],
    output_path: str,
) -> str:
    """Export attacker IPs and credentials as a STIX 2.1 bundle."""
    objects = []

    identity = {
        "type": "identity",
        "spec_version": "2.1",
        "id": f"identity--{uuid.uuid5(uuid.NAMESPACE_URL, 'honeypot-logger')}",
        "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "modified": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "name": "Honeypot Logger",
        "identity_class": "system",
    }
    objects.append(identity)

    for profile in profiles:
        indicator_id = f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, profile.source_ip)}"
        pattern = f"[ipv4-addr:value = '{profile.source_ip}']"

        labels = ["malicious-activity"]
        if profile.is_brute_forcer:
            labels.append("brute-force")
        if profile.is_scanner:
            labels.append("scanner")

        indicator = {
            "type": "indicator",
            "spec_version": "2.1",
            "id": indicator_id,
            "created": profile.first_seen.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "modified": profile.last_seen.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "name": f"Honeypot attacker {profile.source_ip}",
            "description": (
                f"Observed {profile.total_events} events across "
                f"{', '.join(profile.services_targeted)} services. "
                f"Threat score: {profile.threat_score}/100."
            ),
            "pattern": pattern,
            "pattern_type": "stix",
            "valid_from": profile.first_seen.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "labels": labels,
            "indicator_types": ["malicious-activity"],
        }
        objects.append(indicator)

        observed = {
            "type": "observed-data",
            "spec_version": "2.1",
            "id": f"observed-data--{uuid.uuid4()}",
            "created": profile.first_seen.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "modified": profile.last_seen.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "first_observed": profile.first_seen.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "last_observed": profile.last_seen.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "number_observed": profile.total_events,
            "object_refs": [indicator_id],
        }
        objects.append(observed)

    bundle = {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objects,
    }

    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(bundle, f, indent=2)

    return str(path)


def export_csv(
    profiles: list[AttackerProfile],
    output_path: str,
) -> str:
    """Export attacker indicators as CSV."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "source_ip",
            "first_seen",
            "last_seen",
            "total_events",
            "services_targeted",
            "threat_score",
            "is_scanner",
            "is_brute_forcer",
            "credentials_count",
            "payloads_count",
        ])

        for profile in profiles:
            writer.writerow([
                profile.source_ip,
                profile.first_seen.isoformat(),
                profile.last_seen.isoformat(),
                profile.total_events,
                ";".join(profile.services_targeted),
                profile.threat_score,
                profile.is_scanner,
                profile.is_brute_forcer,
                len(profile.credentials_attempted),
                len(profile.payloads),
            ])

    return str(path)
