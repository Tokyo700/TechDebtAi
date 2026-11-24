import re
from datetime import date

import pytest
from typer.testing import CliRunner

from techdebt_ai import cli
from techdebt_ai.analysis.llm_analyzer import LLMAnalyzer
from techdebt_ai.config import Settings
from techdebt_ai.memory import JsonFileMemoryStore, MemoryUnavailableError
from techdebt_ai.pipeline import ReviewPipeline
from techdebt_ai.report import render_markdown
from techdebt_ai.schemas import Flag, TechInput
from tests import factories as F

S = Settings()


class DictCollector:
    """Returns canned RawFindings per tech key; raises for keys mapped to an exception."""

    def __init__(self, table):
        self.table = table

    def collect(self, tech):
        v = self.table[tech.key]
        if isinstance(v, Exception):
            raise v
        f = v(name=tech.name, version=tech.version)
        return f


def make_pipeline(tmp_path, table, today=date(2026, 11, 24), memory=None):
    return ReviewPipeline(
        settings=S,
        collector=DictCollector(table),
        memory=memory or JsonFileMemoryStore(tmp_path / "mem.json"),
        analyzer=LLMAnalyzer(None, S),
        today=lambda: today,
    )


TECHS = TechInput.parse_many("django 5.2\nreact 17\npython 3.8\nmystery 1.0\nbroken 1.0")
TABLE = {
    "django": F.healthy,
    "react": F.ageing,
    "python": F.eol,
    "mystery": lambda **kw: F.findings(pages=False, **kw),
    "broken": RuntimeError("firecrawl exploded"),
}


def test_run_produces_all_flags_and_survives_failures(tmp_path):
    report = make_pipeline(tmp_path, TABLE).run(TECHS)
    flags = {a.name: a.flag for a in report.assessments}
    assert flags == {"django": Flag.GREEN, "react": Flag.AMBER, "python": Flag.RED,
                     "mystery": Flag.UNKNOWN, "broken": Flag.UNKNOWN}
    assert [f.tech for f in report.failures] == ["broken 1.0"]
    assert [a.name for a in report.needs_attention][:2] == ["python", "react"]
    assert all(d.is_first_review for d in report.diffs)


def test_second_run_reports_changes(tmp_path):
    store = JsonFileMemoryStore(tmp_path / "mem.json")
    # Q3: python 3.8 not yet EOL (pretend EOL date is in the future) -> AMBER (minor behind isn't amber; stale isn't) -> GREEN
    q3 = {"python": lambda **kw: F.eol(eol="2027-01-01", **kw)}
    make_pipeline(tmp_path, q3, memory=store).run(TechInput.parse_many("python 3.8"))
    r = make_pipeline(tmp_path, {"python": F.eol}, memory=store).run(TechInput.parse_many("python 3.8"))
    d = r.diffs[0]
    assert d.previous_flag is Flag.GREEN and d.new_flag is Flag.RED
    assert d.summary.startswith("was GREEN, now RED because EOL")
    assert r.assessments[0].change_since_last == d.summary
    assert len(store.get_history("python")) == 2


def test_memory_unavailable_does_not_crash(tmp_path):
    class DeadStore(JsonFileMemoryStore):
        def get_history(self, *a, **k):
            raise MemoryUnavailableError("down")

        def save_assessment(self, a):
            raise MemoryUnavailableError("down")

    r = make_pipeline(tmp_path, TABLE, memory=DeadStore(tmp_path / "x.json")).run(TECHS[:2])
    assert len(r.assessments) == 2
    assert sum("history unavailable" in w for w in r.warnings) == 2
    assert sum("not saved" in w for w in r.warnings) == 2


def test_markdown_every_claim_has_source_or_insufficient_data(tmp_path):
    report = make_pipeline(tmp_path, TABLE).run(TECHS)
    md = render_markdown(report)
    assert "## Needs attention" in md and "## Changed since last review" in md
    assert "firecrawl exploded" in md  # failures listed
    for row in re.findall(r"^\| (Latest version|Last release|Maintenance|End of life) \| (.*) \|$", md, re.M):
        value = row[1]
        assert "[source](http" in value or value == "_insufficient data_", row


def test_cli_review(tmp_path, monkeypatch):
    monkeypatch.setattr(ReviewPipeline, "from_settings",
                        classmethod(lambda cls, s, use_llm=True: make_pipeline(tmp_path, TABLE)))
    techs = tmp_path / "techs.txt"
    techs.write_text("django 5.2\npython 3.8\n")
    out = tmp_path / "r.md"
    res = CliRunner().invoke(cli.app, ["review", "--file", str(techs), "--out", str(out), "--no-llm"])
    assert res.exit_code == 0, res.output
    assert "python 3.8" in res.output and out.exists()
    assert "RED" in out.read_text()


def test_cli_requires_input():
    res = CliRunner().invoke(cli.app, ["review"])
    assert res.exit_code == 2


def test_failed_collection_not_saved(tmp_path):
    store = JsonFileMemoryStore(tmp_path / "mem.json")
    r = make_pipeline(tmp_path, TABLE, memory=store).run(TechInput.parse_many("broken 1.0\ndjango 5.2"))
    assert store.get_history("broken") == [] and len(store.get_history("django")) == 1
    assert any("not saved to memory because collection failed" in w for w in r.warnings)
