from streamlit.testing.v1 import AppTest


def test_dashboard_runs_with_explicit_synthetic_demo():
    app = AppTest.from_file("dashboard/app.py", default_timeout=15).run()
    app.sidebar.radio[0].set_value("Synthetic demo").run()

    assert not app.exception
    assert any(metric.label == "Total alerts" for metric in app.metric)
    assert any(metric.value == "16" for metric in app.metric if metric.label == "Total alerts")
    assert any("Synthetic/mock records" in item.value for item in app.warning)
    assert app.sidebar.toggle[0].value is True
    assert app.sidebar.select_slider[0].value == 2
    assert any("Auto-refresh every 2s" in item.value for item in app.caption)

    app.sidebar.toggle[0].set_value(False).run()
    assert not app.exception
    assert any("Auto-refresh paused" in item.value for item in app.caption)


def test_local_eve_file_without_alerts_does_not_show_synthetic_sample(tmp_path):
    eve_file = tmp_path / "eve.json"
    eve_file.write_text('{"event_type":"stats","stats":{"decoder":{"pkts":12}}}\n', encoding="utf-8")

    app = AppTest.from_file("dashboard/app.py", default_timeout=15).run()
    app.sidebar.radio[0].set_value("Local EVE file").run()
    app.sidebar.text_input[0].set_value(str(eve_file)).run()

    assert not app.exception
    assert not app.metric
    assert any("Chưa có" in item.value for item in app.info)
    assert not any("Synthetic/mock" in item.value for item in app.warning)
    assert any("Local EVE" in item.value for item in app.sidebar.caption)


def test_auto_source_includes_visibly_labeled_mock_activity():
    app = AppTest.from_file("dashboard/app.py", default_timeout=15).run()

    assert not app.exception
    assert app.sidebar.radio[0].value == "Auto"
    assert app.sidebar.checkbox[0].value is True
    assert any(metric.label == "Sự kiện mạng đã đọc" and int(metric.value) >= 5 for metric in app.metric)
    assert any("DEMO giả" in str(warning.value) for warning in app.warning)
    assert any("MOCK · DEMO GIẢ" in frame.value.to_string() for frame in app.dataframe)
