"""Smoke-test the Streamlit page offline with streamlit.testing.AppTest."""
from pathlib import Path

from streamlit.testing.v1 import AppTest

from techdebt_ai.pipeline import ReviewPipeline
from tests.test_pipeline_and_report import TABLE, make_pipeline

APP = str(Path(__file__).resolve().parent.parent / "techdebt_ai" / "app.py")


def test_app_runs_review(tmp_path, monkeypatch):
    monkeypatch.setattr(ReviewPipeline, "from_settings",
                        classmethod(lambda cls, s, use_llm=True: make_pipeline(tmp_path, TABLE)))
    at = AppTest.from_file(APP, default_timeout=30)
    at.run()
    assert not at.exception
    at.text_area[0].set_value("django 5.2\nreact 17\npython 3.8\nbroken 1.0").run()
    at.button[0].click().run()
    assert not at.exception
    md = " ".join(m.value for m in at.markdown)
    assert "python 3.8" in md and "RED" in md
    assert any("broken" in e.value for e in at.error)
    assert [m.value for m in at.metric] == ["1", "1", "1", "1"]
