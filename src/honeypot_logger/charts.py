"""Inline SVG chart generators for honeypot reports."""

from __future__ import annotations

import math


def activity_timeline_svg(
    events: list[tuple[str, str, int]],
    width: int = 620,
    height: int = 120,
) -> str:
    """Timeline with colored dots per service.

    events: list of (hour_label, service, count)
    """
    if not events:
        return ""

    service_colors = {"ssh": "#3fb950", "http": "#58a6ff", "smb": "#d29922"}
    margin = {"left": 40, "right": 20, "top": 20, "bottom": 30}
    plot_w = width - margin["left"] - margin["right"]
    plot_h = height - margin["top"] - margin["bottom"]

    max_count = max(c for _, _, c in events) or 1
    n = len(events)

    lines = [
        f'<svg width="{width}" height="{height}" xmlns="http://www.w3.org/2000/svg">',
        f'<rect width="{width}" height="{height}" fill="#0d1117" rx="6" />',
    ]

    # axis
    ax_y = margin["top"] + plot_h
    lines.append(
        f'<line x1="{margin["left"]}" y1="{ax_y}" '
        f'x2="{margin["left"] + plot_w}" y2="{ax_y}" stroke="#30363d" />'
    )

    for i, (label, service, count) in enumerate(events):
        x = margin["left"] + (i / max(n - 1, 1)) * plot_w
        r = max(3, min(12, (count / max_count) * 12))
        y = ax_y - (count / max_count) * plot_h * 0.85
        color = service_colors.get(service.lower(), "#888")

        lines.append(
            f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{r:.1f}" fill="{color}" opacity="0.7">'
            f"<title>{label} {service}: {count} events</title></circle>"
        )

        if i % max(1, n // 8) == 0:
            lines.append(
                f'<text x="{x:.1f}" y="{ax_y + 14}" text-anchor="middle" '
                f'fill="#666" font-size="9">{label}</text>'
            )

    # legend
    lx = margin["left"]
    for svc, color in service_colors.items():
        lines.append(
            f'<circle cx="{lx}" cy="10" r="4" fill="{color}" />'
            f'<text x="{lx + 8}" y="14" fill="#888" font-size="10">{svc.upper()}</text>'
        )
        lx += 60

    lines.append("</svg>")
    return "\n".join(lines)


def credentials_bar_svg(
    creds: list[tuple[str, int]],
    width: int = 400,
    bar_height: int = 22,
    gap: int = 5,
    max_items: int = 10,
) -> str:
    """Horizontal bar chart of most-tried credentials."""
    creds = creds[:max_items]
    if not creds:
        return ""

    max_val = max(v for _, v in creds) or 1
    label_w = 130
    value_w = 50
    chart_w = width - label_w - value_w
    total_h = len(creds) * (bar_height + gap) + gap

    lines = [f'<svg width="{width}" height="{total_h}" xmlns="http://www.w3.org/2000/svg">']

    y = gap
    for cred, count in creds:
        bar_w = max((count / max_val) * chart_w, 2)
        display = cred[:18] + "..." if len(cred) > 18 else cred
        lines.append(
            f'<text x="{label_w - 8}" y="{y + bar_height / 2 + 4}" '
            f'text-anchor="end" fill="#c8e6c9" font-size="11" '
            f'font-family="monospace">{display}</text>'
        )
        lines.append(
            f'<rect x="{label_w}" y="{y}" width="{bar_w:.1f}" height="{bar_height}" '
            f'rx="3" fill="#f85149" opacity="0.75" />'
        )
        lines.append(
            f'<text x="{label_w + bar_w + 6}" y="{y + bar_height / 2 + 4}" '
            f'fill="#888" font-size="11">{count}</text>'
        )
        y += bar_height + gap

    lines.append("</svg>")
    return "\n".join(lines)


def service_pie_svg(
    services: list[tuple[str, int]],
    size: int = 150,
) -> str:
    """Pie chart of service interaction counts."""
    colors = {"ssh": "#3fb950", "http": "#58a6ff", "smb": "#d29922"}
    total = sum(v for _, v in services)
    if total == 0:
        return ""

    cx = cy = size / 2
    r = size / 2 - 8

    lines = [f'<svg width="{size}" height="{size}" xmlns="http://www.w3.org/2000/svg">']

    start_angle = -math.pi / 2
    for svc, value in services:
        if value == 0:
            continue
        pct = value / total
        end_angle = start_angle + 2 * math.pi * pct
        large_arc = 1 if pct > 0.5 else 0
        color = colors.get(svc.lower(), "#888")

        x1 = cx + r * math.cos(start_angle)
        y1 = cy + r * math.sin(start_angle)
        x2 = cx + r * math.cos(end_angle)
        y2 = cy + r * math.sin(end_angle)

        lines.append(
            f'<path d="M {cx} {cy} L {x1:.2f} {y1:.2f} '
            f'A {r} {r} 0 {large_arc} 1 {x2:.2f} {y2:.2f} Z" '
            f'fill="{color}" opacity="0.85">'
            f"<title>{svc.upper()}: {value} ({pct:.0%})</title></path>"
        )
        start_angle = end_angle

    lines.append("</svg>")
    return "\n".join(lines)
