"""Robust JSONL parser for Suricata EVE alert events."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlsplit

from analyzer.alert_classifier import classify_severity


UNKNOWN = "Unknown"
NETWORK_EVENT_TYPES = {"dns", "http", "tls", "quic", "flow"}


@dataclass
class ParseReport:
    alerts: list[dict[str, Any]] = field(default_factory=list)
    network_events: list[dict[str, Any]] = field(default_factory=list)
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
    is_mock = bool(event.get("mock")) or bool(metadata.get("synthetic"))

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
        "mock": is_mock,
        "source": "MOCK" if is_mock else "SURICATA",
        "mock_scenario": event.get("mock_scenario") or scenario,
        "raw": event,
    }


def normalize_network_event(event: dict[str, Any]) -> dict[str, Any]:
    """Normalize useful network activity while omitting HTTP query strings."""
    event_type = str(event.get("event_type") or UNKNOWN).lower()
    dns = event.get("dns") if isinstance(event.get("dns"), dict) else {}
    http = event.get("http") if isinstance(event.get("http"), dict) else {}
    tls = event.get("tls") if isinstance(event.get("tls"), dict) else {}
    quic = event.get("quic") if isinstance(event.get("quic"), dict) else {}
    flow = event.get("flow") if isinstance(event.get("flow"), dict) else {}

    queries = dns.get("queries") if isinstance(dns.get("queries"), list) else []
    query_names = [str(query.get("rrname")) for query in queries if isinstance(query, dict) and query.get("rrname")]
    domain = (
        http.get("hostname")
        or tls.get("sni")
        or quic.get("sni")
        or (query_names[0] if query_names else None)
    )

    raw_url = str(http.get("url") or "")
    resource = ""
    if raw_url:
        try:
            resource = urlsplit(raw_url).path or "/"
        except ValueError:
            resource = raw_url.split("?", 1)[0].split("#", 1)[0]

    if event_type == "dns":
        rrtypes = sorted({str(query.get("rrtype")) for query in queries if isinstance(query, dict) and query.get("rrtype")})
        summary = f"DNS {dns.get('type', 'message')}" + (f" · {', '.join(rrtypes)}" if rrtypes else "")
    elif event_type == "http":
        method = str(http.get("http_method") or "HTTP")
        status = http.get("status")
        summary = f"{method}" + (f" · status {status}" if status is not None else "")
    elif event_type == "tls":
        summary = str(tls.get("version") or "TLS handshake")
    elif event_type == "quic":
        summary = f"QUIC {quic.get('version', '')}".strip()
    else:
        summary = str(flow.get("state") or flow.get("reason") or "Flow")

    explanations = {
        "dns": "DNS name lookup; it shows a name was queried, not that the website loaded.",
        "http": "Unencrypted HTTP request metadata; the displayed path omits query values.",
        "tls": "TLS connection setup; HTTPS page content and path are encrypted.",
        "quic": "QUIC/HTTP/3 connection metadata; encrypted page content is not visible.",
        "flow": "Connection summary; it does not identify a specific page action.",
    }
    mock = bool(event.get("mock"))

    return {
        "timestamp": str(event.get("timestamp") or UNKNOWN),
        "event_type": event_type.upper(),
        "source_ip": str(event.get("src_ip") or UNKNOWN),
        "destination_ip": str(event.get("dest_ip") or UNKNOWN),
        "destination_port": _optional_int(event.get("dest_port")),
        "protocol": str(event.get("proto") or UNKNOWN).upper(),
        "app_protocol": str(event.get("app_proto") or event_type).lower(),
        "domain": str(domain or ""),
        "resource": resource,
        "summary": summary,
        "explanation": str(event.get("demo_explanation") or explanations.get(event_type, "Network metadata.")),
        "source": "MOCK" if mock else "SURICATA",
        "mock": mock,
        "flow_id": event.get("flow_id"),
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
        event_type = event.get("event_type")
        if event_type == "alert":
            report.alerts.append(normalize_alert_event(event))
        elif event_type in NETWORK_EVENT_TYPES:
            report.network_events.append(normalize_network_event(event))
        else:
            report.skipped_events += 1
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
