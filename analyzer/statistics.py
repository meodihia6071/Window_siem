"""Small, dependency-light aggregate helpers for alert records."""

from __future__ import annotations

import csv
import io
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Iterable


def _key(alert: dict[str, Any], field: str) -> str:
    value = alert.get(field)
    return str(value) if value not in (None, "") else "Unknown"


def count_by(alerts: Iterable[dict[str, Any]], field: str) -> dict[str, int]:
    return dict(Counter(_key(alert, field) for alert in alerts).most_common())


def count_by_sid(alerts: Iterable[dict[str, Any]]) -> dict[str, int]:
    return count_by(alerts, "sid")


def count_by_source_ip(alerts: Iterable[dict[str, Any]]) -> dict[str, int]:
    return count_by(alerts, "source_ip")


def count_by_signature(alerts: Iterable[dict[str, Any]]) -> dict[str, int]:
    return count_by(alerts, "signature")


def build_timeline(alerts: Iterable[dict[str, Any]], bucket_minutes: int = 60) -> list[dict[str, Any]]:
    """Count alerts per UTC time bucket; invalid or missing timestamps are skipped."""
    if bucket_minutes < 1:
        raise ValueError("bucket_minutes must be at least 1")
    counts: Counter[datetime] = Counter()
    for alert in alerts:
        timestamp = alert.get("timestamp")
        if not timestamp or timestamp == "Unknown":
            continue
        try:
            parsed = datetime.fromisoformat(str(timestamp).replace("Z", "+00:00"))
        except ValueError:
            continue
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        parsed = parsed.astimezone(timezone.utc)
        minute = (parsed.minute // bucket_minutes) * bucket_minutes
        bucket = parsed.replace(minute=minute, second=0, microsecond=0)
        counts[bucket] += 1
    return [
        {"timestamp": bucket.isoformat(), "count": counts[bucket]}
        for bucket in sorted(counts)
    ]


CSV_FIELDS = (
    "timestamp",
    "source_ip",
    "source_port",
    "destination_ip",
    "destination_port",
    "protocol",
    "app_protocol",
    "signature",
    "category",
    "severity",
    "severity_label",
    "sid",
    "action",
    "mock",
)


def alerts_to_csv(alerts: Iterable[dict[str, Any]]) -> str:
    output = io.StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=CSV_FIELDS, extrasaction="ignore")
    writer.writeheader()
    for alert in alerts:
        writer.writerow({field: alert.get(field) for field in CSV_FIELDS})
    return output.getvalue()
