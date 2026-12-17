"""Headless smoke test: every Streamlit page renders without exceptions and demo mode works."""
from pathlib import Path

import pytest

pytest.importorskip("streamlit.testing.v1")
from streamlit.testing.v1 import AppTest

APP = str(Path(__file__).resolve().parent.parent / "app.py")
PAGES = ["overview", "files", "qr", "url", "email", "batch", "history"]


def test_all_pages_render_and_demo_runs():
    at = AppTest.from_file(APP, default_timeout=120).run()
    assert not at.exception
    for p in PAGES:
        at.session_state["nav"] = p
        at.run()
        assert not at.exception, (p, [e.value for e in at.exception])
    at.session_state["nav"] = "overview"
    at.run()
    [b for b in at.button if "Demo" in b.label][0].click()
    at.run()
    assert not at.exception and len(at.session_state["history"]) >= 10
    for p in ("overview", "history"):
        at.session_state["nav"] = p
        at.run()
        assert not at.exception


def test_url_page_analysis_flow():
    at = AppTest.from_file(APP, default_timeout=120).run()
    at.session_state["nav"] = "url"
    at.run()
    at.text_input(key="url_in").set_value("http://203.0.113.7/login@verify")
    at.run()
    [b for b in at.button if b.label == "Analiz et"][0].click()
    at.run()
    assert not at.exception
    assert at.session_state["url_state"]["res"]["scan_type"] == "URL"
    at.text_input(key="url_in").set_value("not a url")
    at.run()
    [b for b in at.button if b.label == "Analiz et"][0].click()
    at.run()
    assert "error" in at.session_state["url_state"]
