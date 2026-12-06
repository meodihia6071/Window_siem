"""Streamlit dashboard for Suricata EVE alerts and labeled mock demos."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta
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
MOCK_NETWORK_PATH = PROJECT_ROOT / "samples" / "mock_network_events.jsonl"
SEVERITY_ORDER = ("High", "Medium", "Low", "Unknown")
TABLE_COLUMNS = [
    "timestamp",
    "source",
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


def _resolve_data(
    mode: str,
    local_path: str | None = None,
    uploaded_file: Any = None,
    scenario: str = "random",
    count: int = 16,
    seed: int = 7,
    include_mock_auto: bool = True,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], str, list[str]]:
    warnings: list[str] = []

    if mode == "Synthetic demo":
        records = generate_records(count=count, scenario=scenario, seed=int(seed))
        report = parse_eve_lines([json.dumps(record) for record in records])
        return report.alerts, report.network_events, f"Synthetic demo · {scenario}", report.errors

    if mode == "Upload EVE file":
        if uploaded_file is not None:
            report = _report_from_upload(uploaded_file)
            return report.alerts, report.network_events, f"Uploaded EVE · {uploaded_file.name}", report.errors
        warnings.append("No file uploaded; showing the labeled sample data.")
        report = _sample_report()
        return report.alerts, report.network_events, "Synthetic sample fallback", warnings + report.errors

    if mode == "Local EVE file":
        path_text = local_path or str(EVE_PATH)
        report = parse_eve_file(path_text)
        if not report.alerts:
            warnings.extend(report.errors)
            return report.alerts, report.network_events, f"Local EVE · {path_text}", warnings
        return report.alerts, report.network_events, f"Local EVE · {path_text}", report.errors

    report = parse_eve_file(EVE_PATH)
    alerts = list(report.alerts)
    network_events = list(report.network_events)
    if include_mock_auto:
        mock_alerts = _sample_report()
        mock_network = parse_eve_file(MOCK_NETWORK_PATH)
        alerts.extend(mock_alerts.alerts)
        network_events.extend(mock_network.network_events)
        warnings.extend(report.errors + mock_alerts.errors + mock_network.errors)
        source_label = "Auto · Suricata EVE + labeled MOCK examples" if EVE_PATH.exists() else "Auto · labeled MOCK examples"
        return alerts, network_events, source_label, warnings

    if report.alerts or report.network_events:
        return alerts, network_events, f"Local EVE · {EVE_PATH}", report.errors
    if EVE_PATH.exists():
        warnings.extend(report.errors)
        return alerts, network_events, f"Local EVE · {EVE_PATH}", warnings
    warnings.append("No usable logs/eve.json found; showing the labeled sample data.")
    sample = _sample_report()
    return sample.alerts, sample.network_events, "Synthetic sample fallback", warnings + report.errors + sample.errors


def _chart_from_counts(counts: dict[str, int], key_name: str) -> pd.DataFrame:
    if not counts:
        return pd.DataFrame(columns=[key_name, "alerts"])
    return pd.DataFrame(counts.items(), columns=[key_name, "alerts"]).set_index(key_name)


def _render_dashboard(
    mode: str,
    local_path: str | None,
    uploaded_file: Any,
    scenario: str,
    count: int,
    seed: int,
    live_refresh: bool,
    refresh_seconds: int,
    include_mock_auto: bool,
) -> None:
    alerts, network_events, source_label, warnings = _resolve_data(
        mode,
        local_path=local_path,
        uploaded_file=uploaded_file,
        scenario=scenario,
        count=count,
        seed=seed,
        include_mock_auto=include_mock_auto,
    )
    st.sidebar.caption(f"Loaded: {source_label}")
    for warning in warnings:
        st.sidebar.warning(warning)

    refresh_note = f"Auto-refresh every {refresh_seconds}s" if live_refresh else "Auto-refresh paused"
    refreshed_at = datetime.now().astimezone().strftime("%H:%M:%S %Z")
    st.caption(f"{refresh_note} · Last read: {refreshed_at}")

    if network_events:
        st.subheader("Hoạt động mạng gần đây")
        st.caption(
            "DNS cho biết tên miền được hỏi; TLS/QUIC cho biết tên máy chủ khi metadata hiện rõ; "
            "HTTP có thể hiện host/đường dẫn. HTTPS mã hóa nội dung và đường dẫn trang."
        )
        if any(event.get("mock") for event in network_events):
            st.warning("Có dữ liệu DEMO giả trong bảng. Dòng có Nguồn = MOCK không phải traffic thật hay bằng chứng kiểm thử.")
        event_types = sorted({event.get("event_type", "Unknown") for event in network_events})
        selected_type = st.selectbox("Loại sự kiện mạng", ["All"] + event_types, key="network_event_type")
        domain_filter = st.text_input("Lọc theo domain hoặc đường dẫn", key="network_domain_filter").strip().lower()
        visible_events = [
            event
            for event in sorted(network_events, key=lambda row: row.get("timestamp", ""), reverse=True)
            if (selected_type == "All" or event.get("event_type") == selected_type)
            and domain_filter in f"{event.get('domain', '')} {event.get('resource', '')}".lower()
        ]
        display_events = visible_events[:200]
        display_ids = {id(event) for event in display_events}
        display_events.extend(
            event for event in visible_events if event.get("mock") and id(event) not in display_ids
        )
        st.metric("Sự kiện mạng đã đọc", len(network_events))
        st.dataframe(
            pd.DataFrame(
                [
                    {
                        "Thời gian": event.get("timestamp"),
                        "Nguồn": "MOCK · DEMO GIẢ" if event.get("mock") else "SURICATA · THẬT",
                        "Loại": event.get("event_type"),
                        "IP nguồn": event.get("source_ip"),
                        "IP đích": event.get("destination_ip"),
                        "Cổng đích": event.get("destination_port"),
                        "Giao thức": event.get("app_protocol") or event.get("protocol"),
                        "Trang / domain": event.get("domain"),
                        "Đường dẫn HTTP": event.get("resource"),
                        "Sự kiện": event.get("summary"),
                        "Ý nghĩa": event.get("explanation"),
                    }
                    for event in display_events
                ]
            ),
            width="stretch",
            hide_index=True,
        )
    else:
        st.info("Chưa có sự kiện DNS, HTTP, TLS, QUIC hoặc flow trong EVE source này.")

    if not alerts:
        st.info("Chưa có security alert. Hoạt động mạng phía trên là metadata quan sát, không phải cảnh báo phát hiện.")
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


def main() -> None:
    st.set_page_config(page_title="Windows Suricata SOC Lab", layout="wide")
    st.title("Windows Suricata SOC Lab")
    st.caption("Network IDS alert review · Windows sensor · EVE JSON")

    mode = st.sidebar.radio(
        "Data source",
        ("Auto", "Local EVE file", "Upload EVE file", "Synthetic demo"),
        help="Synthetic records are labeled and are not detection evidence.",
    )
    local_path: str | None = None
    uploaded_file: Any = None
    scenario = "random"
    count = 16
    seed = 7
    include_mock_auto = False

    if mode == "Auto":
        include_mock_auto = st.sidebar.checkbox(
            "Include labeled MOCK examples",
            value=True,
            help="Adds clearly labeled demo alerts and website activity alongside real Suricata EVE events.",
        )

    if mode == "Local EVE file":
        local_path = st.sidebar.text_input("EVE JSONL path", value=str(EVE_PATH))
    elif mode == "Upload EVE file":
        uploaded_file = st.sidebar.file_uploader(
            "Choose eve.json (JSON Lines)", type=("json", "jsonl")
        )
    elif mode == "Synthetic demo":
        scenario = st.sidebar.selectbox("Demo scenario", SCENARIO_NAMES, index=0)
        count = st.sidebar.slider("Alert count", min_value=1, max_value=100, value=16)
        seed = int(st.sidebar.number_input("Random seed", min_value=0, value=7, step=1))

    live_refresh = st.sidebar.toggle(
        "Live refresh",
        value=True,
        help="Re-read the selected EVE source automatically while this dashboard is open.",
    )
    refresh_seconds = st.sidebar.select_slider(
        "Refresh interval (seconds)",
        options=(1, 2, 5, 10, 30),
        value=2,
        disabled=not live_refresh,
    )
    run_every = timedelta(seconds=refresh_seconds) if live_refresh else None

    @st.fragment(run_every=run_every)
    def refreshable_dashboard() -> None:
        _render_dashboard(
            mode=mode,
            local_path=local_path,
            uploaded_file=uploaded_file,
            scenario=scenario,
            count=count,
            seed=seed,
            live_refresh=live_refresh,
            refresh_seconds=refresh_seconds,
            include_mock_auto=include_mock_auto,
        )

    refreshable_dashboard()


if __name__ == "__main__":
    main()
