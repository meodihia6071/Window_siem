from __future__ import annotations

import json
from datetime import datetime, timezone

from analyzer.alert_classifier import classify_severity
from analyzer.eve_parser import parse_eve_file, parse_eve_lines
from analyzer.statistics import (
    alerts_to_csv,
    build_timeline,
    count_by_sid,
    count_by_source_ip,
)
from samples.generate_mock_alerts import generate_records


def alert_event(**overrides):
    event = {
        "timestamp": "2026-12-06T10:15:00.000Z",
        "event_type": "alert",
        "src_ip": "198.51.100.23",
        "src_port": 50000,
        "dest_ip": "203.0.113.10",
        "dest_port": 8080,
        "proto": "TCP",
        "app_proto": "http",
        "alert": {
            "signature_id": 1000004,
            "signature": "Test signature",
            "category": "Web Application Attack",
            "severity": 1,
            "action": "allowed",
        },
    }
    event.update(overrides)
    return event


def test_parser_keeps_alerts_skips_other_events_and_reports_bad_json():
    lines = [
        json.dumps(alert_event()),
        "{not-json}",
        json.dumps({"event_type": "stats"}),
    ]
    report = parse_eve_lines(lines)

    assert len(report.alerts) == 1
    assert report.errors and "Line 2" in report.errors[0]
    assert report.skipped_events == 1
    assert report.total_lines == 3


def test_parser_normalizes_dns_tls_and_http_activity_without_query_values():
    events = [
        {
            "timestamp": "2026-12-07T10:00:00Z",
            "event_type": "dns",
            "src_ip": "192.0.2.10",
            "dest_ip": "192.0.2.1",
            "proto": "UDP",
            "dns": {"type": "query", "queries": [{"rrname": "example.invalid", "rrtype": "A"}]},
        },
        {
            "timestamp": "2026-12-07T10:00:01Z",
            "event_type": "tls",
            "src_ip": "192.0.2.10",
            "dest_ip": "198.51.100.10",
            "dest_port": 443,
            "proto": "TCP",
            "tls": {"sni": "secure.example.invalid", "version": "TLS 1.3"},
        },
        {
            "timestamp": "2026-12-07T10:00:02Z",
            "event_type": "http",
            "src_ip": "192.0.2.10",
            "dest_ip": "198.51.100.20",
            "proto": "TCP",
            "http": {"hostname": "plain.example.invalid", "url": "/login?token=private", "http_method": "GET"},
            "mock": True,
            "demo_explanation": "Synthetic HTTP example.",
        },
    ]
    report = parse_eve_lines([json.dumps(event) for event in events])

    assert [event["event_type"] for event in report.network_events] == ["DNS", "TLS", "HTTP"]
    assert [event["domain"] for event in report.network_events] == [
        "example.invalid",
        "secure.example.invalid",
        "plain.example.invalid",
    ]
    assert report.network_events[2]["resource"] == "/login"
    assert "private" not in json.dumps(report.network_events[2])
    assert report.network_events[2]["source"] == "MOCK"
    assert report.network_events[2]["explanation"] == "Synthetic HTTP example."


def test_parser_handles_empty_input_and_missing_fields():
    assert parse_eve_lines("").alerts == []
    report = parse_eve_lines(json.dumps({"event_type": "alert"}))
    alert = report.alerts[0]

    assert alert["source_ip"] == "Unknown"
    assert alert["signature"] == "Unknown"
    assert alert["sid"] is None
    assert alert["severity_label"] == "Unknown"


def test_parser_file_handles_empty_and_missing_files(tmp_path):
    empty = tmp_path / "empty.jsonl"
    empty.write_text("", encoding="utf-8")
    assert parse_eve_file(empty).alerts == []
    assert parse_eve_file(tmp_path / "missing.jsonl").errors


def test_classifier_uses_suricata_severity_and_unknown_for_invalid_values():
    assert classify_severity(1) == "High"
    assert classify_severity("2") == "Medium"
    assert classify_severity(3) == "Low"
    assert classify_severity(None) == "Unknown"
    assert classify_severity("bad") == "Unknown"


def test_statistics_count_sid_and_source_and_build_utc_timeline():
    report = parse_eve_lines(
        [
            json.dumps(alert_event()),
            json.dumps(alert_event(timestamp="2026-12-06T10:45:00+00:00", src_port=50001)),
        ]
    )
    assert count_by_sid(report.alerts) == {"1000004": 2}
    assert count_by_source_ip(report.alerts) == {"198.51.100.23": 2}
    assert build_timeline(report.alerts, bucket_minutes=60) == [
        {"timestamp": "2026-12-06T10:00:00+00:00", "count": 2}
    ]


def test_csv_export_includes_header_and_mock_marker():
    record = normalize_generated_mock()
    text = alerts_to_csv([record])
    assert "severity_label" in text.splitlines()[0]
    assert ",True" in text


def normalize_generated_mock():
    record = generate_records(1, scenario="http_traversal", seed=3)[0]
    from analyzer.eve_parser import normalize_alert_event

    return normalize_alert_event(record)


def test_mock_generator_supports_selected_and_random_scenarios():
    selected = generate_records(2, scenario="http_traversal", seed=1)
    random_one = generate_records(5, scenario="random", seed=7, start=datetime(2026, 1, 1, tzinfo=timezone.utc))
    random_two = generate_records(5, scenario="random", seed=7, start=datetime(2026, 1, 1, tzinfo=timezone.utc))

    assert all(row["mock"] is True for row in selected + random_one)
    assert all(row["alert"]["signature_id"] == 1000004 for row in selected)
    assert random_one == random_two
