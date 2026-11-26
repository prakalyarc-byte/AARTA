from pathlib import Path

from streamlit.testing.v1 import AppTest


def test_dashboard_renders_without_streamlit_exceptions():
    dashboard = Path(__file__).parents[1] / "aarta" / "ui" / "dashboard_final.py"
    app = AppTest.from_file(str(dashboard), default_timeout=15).run()
    assert not app.exception
