"""Severity classification helpers for normalized Suricata alerts."""

from __future__ import annotations

from typing import Any


def classify_severity(severity: Any) -> str:
    """Map Suricata severity 1/2/3 to High/Medium/Low; missing values stay Unknown."""
    try:
        value = int(severity)
    except (TypeError, ValueError):
        return "Unknown"

    if value == 1:
        return "High"
    if value == 2:
        return "Medium"
    if value >= 3:
        return "Low"
    return "Unknown"


def classify_alert(alert: dict[str, Any]) -> str:
    """Classify one normalized alert by its numeric Suricata severity."""
    return classify_severity(alert.get("severity"))
