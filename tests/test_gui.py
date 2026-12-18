"""End-to-end tests that drive the real desktop window.

They are skipped automatically when no display is available (for example on
a headless server without Xvfb), or when SENTINEL_SKIP_GUI_TESTS is set.
"""

import os
import time

import pytest

tk = pytest.importorskip("tkinter")

import ids  # noqa: E402


def _display_available() -> bool:
    # Headless macOS CI runners hang (rather than fail) when Tk opens a window,
    # so CI can opt out of the window tests explicitly.
    if os.environ.get("SENTINEL_SKIP_GUI_TESTS"):
        return False
    try:
        root = tk.Tk()
        root.destroy()
        return True
    except tk.TclError:
        return False


pytestmark = pytest.mark.skipif(not _display_available(), reason="no display available for Tk")

import main  # noqa: E402


@pytest.fixture
def app():
    window = main.SentinelApp()
    window.quiet = True
    window.withdraw()
    yield window
    window.destroy()


def wait_for_load(app, timeout=15):
    deadline = time.time() + timeout
    app.update()
    while time.time() < deadline:
        app.update()
        if not app._busy and app._jobs.empty():
            app.update()
            return
        time.sleep(0.02)
    raise AssertionError("log did not finish loading")


def test_window_layout(app):
    assert app.title() == "Sentinel IDS"
    assert set(app.pages) == {"dashboard", "alerts", "events", "import", "settings"}
    for key in app.pages:
        app.show_page(key)
        assert app.nav[key].active
        assert app.current_page == key


def test_load_sample_populates_every_page(app):
    app.load_sample()
    wait_for_load(app)
    assert app.result is not None
    dash = app.pages["dashboard"]
    assert dash.card_events.value.cget("text") == f"{app.result.summary.total_events:,}"
    assert dash.card_alerts.value.cget("text") == str(len(app.result.alerts))
    assert len(dash.table.get_children()) == len(app.result.alerts)
    # Highest severity first on the dashboard.
    first = dash.table.item(dash.table.get_children()[0], "values")
    assert first[0] == "Critical"
    assert "CRITICAL" in app.status_pill.cget("text")
    assert app.nav["alerts"].badge.cget("text") == str(len(app.result.alerts))
    events = app.pages["events"]
    assert len(events.table.get_children()) == len(app.result.parse.events)


def test_alert_filters_and_detail(app):
    app.load_sample()
    wait_for_load(app)
    page = app.pages["alerts"]
    page.severity_var.set("Critical")
    page.populate()
    rows = page.table.get_children()
    assert rows and all(page.table.set(r, "severity") == "Critical" for r in rows)
    page.severity_var.set("All")
    page.search_var.set("10.0.1.77")
    app.update()
    assert page.table.get_children() == ("ALERT-0005",)
    app.show_alert("ALERT-0001")
    app.update()
    assert app.current_page == "alerts"
    assert page.table.selection() == ("ALERT-0001",)
    text = page.detail.get("1.0", "end")
    assert "203.0.113.45" in text and "RECOMMENDED RESPONSE" in text


def test_invalid_file_shows_useful_error(app, tmp_path):
    bad = tmp_path / "bad.csv"
    bad.write_text("a,b,c\n1,2,3\n", encoding="utf-8")
    app.load_file(str(bad))
    wait_for_load(app)
    assert app.result is None
    kind, message = app.last_notice
    assert kind == "error"
    assert "missing required column" in message
    status = app.pages["import"].status.get("1.0", "end")
    assert "Could not import bad.csv" in status


def test_partially_invalid_file_warns_and_loads(app, sample):
    app.load_file(sample("sample_invalid_rows.csv"))
    wait_for_load(app)
    assert app.result is not None
    kind, message = app.last_notice
    assert kind == "warning"
    assert "7 row(s)" in message
    errors = app.pages["events"].errors
    assert len(errors.get_children()) == 7


def test_settings_rerun_detection(app):
    app.load_sample()
    wait_for_load(app)
    before = len(app.result.alerts)
    settings = app.pages["settings"]
    settings.vars["volume_threshold"].set("1000")
    settings.apply()
    app.update()
    assert app.config_.volume_threshold == 1000
    assert len(app.result.alerts) < before
    settings.vars["volume_threshold"].set("abc")
    settings.apply()
    assert app.last_notice[0] == "error"
    settings.reset()
    assert len(app.result.alerts) == before


def test_exports_from_window(app, tmp_path, monkeypatch):
    app.load_sample()
    wait_for_load(app)
    targets = iter([tmp_path / "a.csv", tmp_path / "r.json", tmp_path / "r.html"])
    monkeypatch.setattr(main.filedialog, "asksaveasfilename", lambda **kw: str(next(targets)))
    app.export_csv()
    app.export_json()
    app.export_html()
    for name in ("a.csv", "r.json", "r.html"):
        assert (tmp_path / name).stat().st_size > 0


def test_export_without_log(app):
    app.export_csv()
    assert app.last_notice[0] == "info"


def test_choose_file_uses_picker(app, monkeypatch, sample):
    monkeypatch.setattr(main.filedialog, "askopenfilename", lambda **kw: sample("sample_normal.csv"))
    app.choose_file()
    wait_for_load(app)
    assert os.path.basename(app.result.parse.path) == "sample_normal.csv"
    assert "ALL CLEAR" in app.status_pill.cget("text")


def test_charts_draw(app):
    app.load_sample()
    wait_for_load(app)
    app.deiconify()
    app.show_page("dashboard")
    app.update()
    dash = app.pages["dashboard"]
    dash.timeline_chart.redraw()
    dash.severity_chart.redraw()
    assert len(dash.timeline_chart.find_all()) > 20
    assert len(dash.severity_chart.find_all()) >= 12
