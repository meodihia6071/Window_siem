"""Robust JSONL parser for Suricata EVE alert events."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from analyzer.alert_classifier import classify_severity


UNKNOWN = "Unknown"


@dataclass
class ParseReport:
    alerts: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    total_lines: int = 0
    skipped_events: int = 0


def _optional_int(value: Any) -> int | None:
    try:
        if value is None or value == "":
            return None
        return int(value)
    except (TypeError, ValueError):
        return None


def normalize_alert_event(event: dict[str, Any]) -> dict[str, Any]:
    """Normalize one EVE alert while preserving safe defaults for missing fields."""
    alert = event.get("alert")
    if not isinstance(alert, dict):
        alert = {}
    metadata = alert.get("metadata")
    if not isinstance(metadata, dict):
        metadata = {}

    severity = _optional_int(alert.get("severity"))
    sid = _optional_int(alert.get("signature_id", event.get("sid")))
    proto = event.get("proto") or event.get("protocol") or UNKNOWN
    app_proto = event.get("app_proto") or UNKNOWN
    scenario = metadata.get("scenario")
    if isinstance(scenario, list):
        scenario = scenario[0] if scenario else None

    return {
        "timestamp": str(event.get("timestamp") or UNKNOWN),
        "source_ip": str(event.get("src_ip") or event.get("source_ip") or UNKNOWN),
        "source_port": _optional_int(event.get("src_port")),
        "destination_ip": str(event.get("dest_ip") or event.get("destination_ip") or UNKNOWN),
        "destination_port": _optional_int(event.get("dest_port")),
        "protocol": str(proto).upper(),
        "app_protocol": str(app_proto).lower(),
        "signature": str(alert.get("signature") or event.get("signature") or UNKNOWN),
        "category": str(alert.get("category") or UNKNOWN),
        "severity": severity,
        "severity_label": classify_severity(severity),
        "sid": sid,
        "action": str(alert.get("action") or UNKNOWN),
        "flow_id": event.get("flow_id"),
        "mock": bool(event.get("mock")) or bool(metadata.get("synthetic")),
        "mock_scenario": event.get("mock_scenario") or scenario,
        "raw": event,
    }


def parse_eve_lines(lines: Iterable[str] | str) -> ParseReport:
    """Parse JSON Lines, keeping valid alerts and recording malformed lines."""
    source_lines = lines.splitlines() if isinstance(lines, str) else lines
    report = ParseReport()
    for line_number, raw_line in enumerate(source_lines, start=1):
        report.total_lines += 1
        line = raw_line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError as exc:
            report.errors.append(f"Line {line_number}: invalid JSON ({exc.msg})")
            continue
        if not isinstance(event, dict):
            report.errors.append(f"Line {line_number}: expected a JSON object")
            continue
        if event.get("event_type") != "alert":
            report.skipped_events += 1
            continue
        report.alerts.append(normalize_alert_event(event))
    return report


def parse_eve_file(path: str | Path) -> ParseReport:
    """Read and parse a Suricata EVE JSONL file, including empty/missing files."""
    source = Path(path)
    if not source.exists():
        return ParseReport(errors=[f"File not found: {source}"])
    try:
        with source.open("r", encoding="utf-8-sig", errors="replace") as handle:
            return parse_eve_lines(handle)
    except OSError as exc:
        return ParseReport(errors=[f"Could not read {source}: {exc}"])
