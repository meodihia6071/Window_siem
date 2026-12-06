from streamlit.testing.v1 import AppTest


def test_dashboard_starts_with_sample_fallback():
    app = AppTest.from_file("dashboard/app.py", default_timeout=15).run()

    assert not app.exception
    assert any(metric.label == "Total alerts" for metric in app.metric)
    assert any(metric.value == "8" for metric in app.metric if metric.label == "Total alerts")
