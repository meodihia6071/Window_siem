"""Streamlit dashboard for Suricata EVE alerts and labeled mock demos."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pandas as pd
import streamlit as st

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from analyzer.eve_parser import ParseReport, normalize_alert_event, parse_eve_file, parse_eve_lines
from analyzer.statistics import (
    alerts_to_csv,
    build_timeline,
    count_by_signature,
    count_by_source_ip,
)
from samples.generate_mock_alerts import SCENARIO_NAMES, generate_records


EVE_PATH = PROJECT_ROOT / "logs" / "eve.json"
SAMPLE_PATH = PROJECT_ROOT / "samples" / "mock_alerts.jsonl"
SEVERITY_ORDER = ("High", "Medium", "Low", "Unknown")
TABLE_COLUMNS = [
    "timestamp",
    "severity_label",
    "source_ip",
    "destination_ip",
    "protocol",
    "signature",
    "category",
    "sid",
    "mock",
]


def _sample_report() -> ParseReport:
    return parse_eve_file(SAMPLE_PATH)


def _report_from_upload(uploaded_file: Any) -> ParseReport:
    payload = uploaded_file.getvalue().decode("utf-8-sig", errors="replace")
    return parse_eve_lines(payload)


def _resolve_data() -> tuple[list[dict[str, Any]], str, list[str]]:
    mode = st.sidebar.radio(
        "Data source",
        ("Auto", "Local EVE file", "Upload EVE file", "Synthetic demo"),
        help="Synthetic records are labeled and are not detection evidence.",
    )
    warnings: list[str] = []

    if mode == "Synthetic demo":
        scenario = st.sidebar.selectbox("Demo scenario", SCENARIO_NAMES, index=0)
        count = st.sidebar.slider("Alert count", min_value=1, max_value=100, value=16)
        seed = st.sidebar.number_input("Random seed", min_value=0, value=7, step=1)
        records = generate_records(count=count, scenario=scenario, seed=int(seed))
        report = parse_eve_lines([json.dumps(record) for record in records])
        return report.alerts, f"Synthetic demo · {scenario}", report.errors

    if mode == "Upload EVE file":
        uploaded = st.sidebar.file_uploader("Choose eve.json (JSON Lines)", type=("json", "jsonl"))
        if uploaded is not None:
            report = _report_from_upload(uploaded)
            return report.alerts, f"Uploaded EVE · {uploaded.name}", report.errors
        warnings.append("No file uploaded; showing the labeled sample data.")
        report = _sample_report()
        return report.alerts, "Synthetic sample fallback", warnings + report.errors

    if mode == "Local EVE file":
        path_text = st.sidebar.text_input("EVE JSONL path", value=str(EVE_PATH))
        report = parse_eve_file(path_text)
        if not report.alerts:
            warnings.append("No alert records found in the selected file; showing the labeled sample data.")
            sample = _sample_report()
            return sample.alerts, "Synthetic sample fallback", warnings + report.errors + sample.errors
        return report.alerts, f"Local EVE · {path_text}", report.errors

    report = parse_eve_file(EVE_PATH)
    if report.alerts:
        return report.alerts, f"Local EVE · {EVE_PATH}", report.errors
    warnings.append("No usable logs/eve.json found; showing the labeled sample data.")
    sample = _sample_report()
    return sample.alerts, "Synthetic sample fallback", warnings + report.errors + sample.errors


def _chart_from_counts(counts: dict[str, int], key_name: str) -> pd.DataFrame:
    if not counts:
        return pd.DataFrame(columns=[key_name, "alerts"])
    return pd.DataFrame(counts.items(), columns=[key_name, "alerts"]).set_index(key_name)


def main() -> None:
    st.set_page_config(page_title="Windows Suricata SOC Lab", layout="wide")
    st.title("Windows Suricata SOC Lab")
    st.caption("Network IDS alert review · Windows sensor · EVE JSON")

    alerts, source_label, warnings = _resolve_data()
    st.sidebar.caption(f"Loaded: {source_label}")
    for warning in warnings:
        st.sidebar.warning(warning)

    if not alerts:
        st.info("No alert records are available. Start Suricata or choose Synthetic demo.")
        return

    if any(alert.get("mock") for alert in alerts):
        st.warning("Synthetic/mock records are displayed. They are not Suricata alerts or test evidence.")

    severity_counts = {level: sum(a.get("severity_label") == level for a in alerts) for level in SEVERITY_ORDER}
    metric_columns = st.columns(5)
    metric_columns[0].metric("Total alerts", len(alerts))
    metric_columns[1].metric("High", severity_counts["High"])
    metric_columns[2].metric("Medium", severity_counts["Medium"])
    metric_columns[3].metric("Low", severity_counts["Low"])
    metric_columns[4].metric("Unknown", severity_counts["Unknown"])

    st.subheader("Alert overview")
    overview_left, overview_right = st.columns(2)
    with overview_left:
        st.markdown("**Alerts by severity**")
        severity_frame = pd.DataFrame(
            {"severity": list(severity_counts), "alerts": list(severity_counts.values())}
        ).set_index("severity")
        st.bar_chart(severity_frame)
    with overview_right:
        st.markdown("**Alert timeline (UTC, hourly)**")
        timeline = build_timeline(alerts, bucket_minutes=60)
        if timeline:
            timeline_frame = pd.DataFrame(timeline)
            timeline_frame["timestamp"] = pd.to_datetime(timeline_frame["timestamp"], utc=True)
            st.line_chart(timeline_frame.set_index("timestamp"))
        else:
            st.caption("No valid timestamps to plot.")

    top_left, top_right = st.columns(2)
    with top_left:
        st.markdown("**Top source IPs**")
        st.bar_chart(_chart_from_counts(count_by_source_ip(alerts), "source_ip").head(10))
    with top_right:
        st.markdown("**Top signatures**")
        st.bar_chart(_chart_from_counts(count_by_signature(alerts), "signature").head(10))

    st.subheader("Alert table")
    available_severities = [level for level in SEVERITY_ORDER if any(a.get("severity_label") == level for a in alerts)]
    selected_severities = st.multiselect(
        "Severity filter",
        available_severities,
        default=available_severities,
    )
    source_query = st.text_input("Filter by source IP", value="").strip().lower()
    signature_query = st.text_input("Filter by signature", value="").strip().lower()

    filtered = [
        alert
        for alert in alerts
        if alert.get("severity_label") in selected_severities
        and source_query in str(alert.get("source_ip", "")).lower()
        and signature_query in str(alert.get("signature", "")).lower()
    ]
    st.dataframe(
        pd.DataFrame([{key: alert.get(key) for key in TABLE_COLUMNS} for alert in filtered]),
        width="stretch",
        hide_index=True,
    )

    st.download_button(
        "Download filtered alerts as CSV",
        data=alerts_to_csv(filtered),
        file_name="suricata_alert_report.csv",
        mime="text/csv",
        disabled=not filtered,
    )

    if filtered:
        labels = [
            f"{index}: {alert.get('timestamp')} · SID {alert.get('sid')} · {alert.get('signature')}"
            for index, alert in enumerate(filtered)
        ]
        selected_index = st.selectbox("Alert details", range(len(filtered)), format_func=lambda i: labels[i])
        with st.expander("Selected alert record", expanded=True):
            st.json(filtered[selected_index].get("raw", filtered[selected_index]))


if __name__ == "__main__":
    main()
