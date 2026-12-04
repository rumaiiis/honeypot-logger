"""Synthetic geolocation mapping for attacker IPs.

Uses deterministic mapping from IP octets to countries/cities for
consistent demo output. All data is synthetic -- no GeoIP database needed.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

SYNTHETIC_GEO: dict[str, dict] = {
    "192.0.2": {"country": "CN", "city": "Shanghai", "lat": 31.23, "lon": 121.47},
    "198.51.100": {"country": "RU", "city": "Moscow", "lat": 55.75, "lon": 37.62},
    "203.0.113": {"country": "KP", "city": "Pyongyang", "lat": 39.03, "lon": 125.75},
}

FALLBACK_GEO = [
    {"country": "IR", "city": "Tehran", "lat": 35.69, "lon": 51.39},
    {"country": "BR", "city": "Sao Paulo", "lat": -23.55, "lon": -46.63},
    {"country": "NG", "city": "Lagos", "lat": 6.52, "lon": 3.38},
    {"country": "VN", "city": "Hanoi", "lat": 21.03, "lon": 105.85},
    {"country": "RO", "city": "Bucharest", "lat": 44.43, "lon": 26.10},
    {"country": "UA", "city": "Kyiv", "lat": 50.45, "lon": 30.52},
    {"country": "ID", "city": "Jakarta", "lat": -6.21, "lon": 106.85},
    {"country": "PK", "city": "Karachi", "lat": 24.86, "lon": 67.01},
]

COUNTRY_NAMES = {
    "CN": "China", "RU": "Russia", "KP": "North Korea", "IR": "Iran",
    "BR": "Brazil", "NG": "Nigeria", "VN": "Vietnam", "RO": "Romania",
    "UA": "Ukraine", "ID": "Indonesia", "PK": "Pakistan",
}


@dataclass
class GeoLocation:
    """Geographic location for an IP address."""
    ip: str
    country_code: str
    country_name: str
    city: str
    latitude: float
    longitude: float


def lookup_ip(ip: str) -> GeoLocation:
    """Map an IP to a synthetic geographic location.

    Deterministic: same IP always returns the same location.
    Uses the first three octets for RFC 5737 ranges, falls back
    to a hash-based selection from the fallback list.
    """
    octets = ip.split(".")
    prefix = ".".join(octets[:3])

    geo = SYNTHETIC_GEO.get(prefix)
    if geo is None:
        idx = sum(int(o) for o in octets) % len(FALLBACK_GEO)
        geo = FALLBACK_GEO[idx]

    return GeoLocation(
        ip=ip,
        country_code=geo["country"],
        country_name=COUNTRY_NAMES.get(geo["country"], geo["country"]),
        city=geo["city"],
        latitude=geo["lat"],
        longitude=geo["lon"],
    )


def lookup_profiles(profiles: list) -> dict[str, GeoLocation]:
    """Batch-lookup geo for a list of AttackerProfile objects."""
    return {p.source_ip: lookup_ip(p.source_ip) for p in profiles}


def build_origin_map_svg(locations: list[GeoLocation], width: int = 600, height: int = 300) -> str:
    """Build an SVG world map visualization with attacker origin markers.

    Uses a simplified equirectangular projection. The map is a dark rectangle
    with green dots at attacker locations, sized by the number of attackers
    per city.
    """
    if not locations:
        return '<svg width="600" height="300" xmlns="http://www.w3.org/2000/svg"><text x="300" y="150" fill="#888" text-anchor="middle">No data</text></svg>'

    city_counts: dict[str, tuple[GeoLocation, int]] = {}
    for loc in locations:
        key = f"{loc.latitude},{loc.longitude}"
        if key in city_counts:
            geo, count = city_counts[key]
            city_counts[key] = (geo, count + 1)
        else:
            city_counts[key] = (loc, 1)

    def _project(lat: float, lon: float) -> tuple[float, float]:
        x = (lon + 180) / 360 * width
        y = (90 - lat) / 180 * height
        return x, y

    continents = [
        "M120,70 L130,65 L145,68 L140,80 L150,100 L145,130 L130,135 L118,100 Z",
        "M155,55 L160,45 L170,42 L185,45 L190,52 L188,58 L180,60 L175,55 L170,60 Z",
        "M270,55 L340,50 L380,55 L410,80 L395,95 L370,110 L340,100 L310,95 L290,80 L275,70 Z",
        "M305,130 L340,120 L380,130 L395,160 L380,200 L350,210 L320,195 L310,165 Z",
        "M400,65 L480,55 L540,80 L530,110 L500,130 L460,120 L430,100 L415,80 Z",
        "M480,170 L520,165 L540,180 L530,210 L500,215 L480,200 Z",
    ]

    lines = [
        f'<svg width="{width}" height="{height}" xmlns="http://www.w3.org/2000/svg">',
        f'<rect width="{width}" height="{height}" fill="#0a0f0a" rx="8"/>',
    ]

    for path in continents:
        lines.append(f'<path d="{path}" fill="#0d2818" stroke="#0b3d20" stroke-width="0.5" opacity="0.6"/>')

    lines.append('<line x1="0" y1="150" x2="600" y2="150" stroke="#0b3d20" stroke-width="0.3" opacity="0.4"/>')

    for key, (geo, count) in city_counts.items():
        x, y = _project(geo.latitude, geo.longitude)
        radius = min(4 + count * 2, 12)
        lines.extend([
            f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{radius + 4}" fill="#00ff88" opacity="0.1"/>',
            f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{radius}" fill="#00ff88" opacity="0.7"/>',
            f'<text x="{x:.1f}" y="{y - radius - 4:.1f}" fill="#8bffbe" font-size="9" '
            f'font-family="monospace" text-anchor="middle">{geo.city} ({count})</text>',
        ])

    lines.append('</svg>')
    return "\n".join(lines)
