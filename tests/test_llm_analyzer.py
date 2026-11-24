import json
from datetime import date

from techdebt_ai.analysis import rules
from techdebt_ai.analysis.llm_analyzer import LLMAnalyzer, extract_json, make_llm_client
from techdebt_ai.config import Settings
from techdebt_ai.schemas import Flag
from tests.factories import EOL_URL, REL_URL, SEC_URL, eol, healthy

TODAY = date(2026, 11, 24)
S = Settings()


class ScriptedLLM:
    name = "fake:llm"

    def __init__(self, *outputs):
        self.outputs = list(outputs)
        self.prompts: list[str] = []

    def complete(self, system, user):
        self.prompts.append(user)
        out = self.outputs.pop(0)
        if isinstance(out, Exception):
            raise out
        return out if isinstance(out, str) else json.dumps(out)


def good_output(**over):
    base = {
        "latest_version": {"value": "3.14.1", "source_url": REL_URL},
        "version_gap": "6 minor versions behind",
        "last_release_date": {"value": "2026-10-10", "source_url": REL_URL},
        "maintenance_activity": {"value": "active", "source_url": REL_URL},
        "eol_date": {"value": "2024-10-07", "source_url": EOL_URL},
        "vulnerabilities": [],
        "flag": "RED",
        "flag_reason": "Python 3.8 reached EOL on 2024-10-07.",
        "flag_evidence_urls": [EOL_URL],
        "suggested_action": "upgrade",
        "priority": 2,
    }
    base.update(over)
    return base


def run(f, *outputs, previous=None):
    llm = ScriptedLLM(*outputs)
    a = LLMAnalyzer(llm, S).analyze(f, rules.evaluate(f, TODAY, S), previous, TODAY)
    return a, llm


def test_valid_output_used():
    a, llm = run(eol(), "```json\n" + json.dumps(good_output()) + "\n```")
    assert a.flag is Flag.RED and a.analyzer == "fake:llm"
    assert a.flag_reason.startswith("Python 3.8 reached EOL")
    assert len(llm.prompts) == 1
    assert "TRIGGERED" in llm.prompts[0] and EOL_URL in llm.prompts[0]


def test_retry_once_on_invalid_then_succeed():
    a, llm = run(eol(), "not json at all", good_output())
    assert a.analyzer == "fake:llm"
    assert len(llm.prompts) == 2 and "PREVIOUS OUTPUT WAS INVALID" in llm.prompts[1]


def test_falls_back_after_two_invalid_outputs():
    a, llm = run(eol(), "nope", {"flag": "PURPLE"})
    assert a.analyzer == "rules" and a.flag is Flag.RED
    assert any("invalid JSON twice" in n for n in a.notes)
    assert len(llm.prompts) == 2


def test_claim_without_source_is_invalid_and_retried():
    bad = good_output(latest_version={"value": "3.14.1", "source_url": None})
    a, llm = run(eol(), bad, good_output())
    assert len(llm.prompts) == 2 and a.analyzer == "fake:llm"


def test_llm_cannot_downgrade_flag():
    a, _ = run(eol(), good_output(flag="GREEN", flag_reason="looks fine", suggested_action="none", priority=5))
    assert a.flag is Flag.RED
    assert "EOL" in a.flag_reason and a.priority == 2
    assert any("may not downgrade" in n for n in a.notes)


def test_llm_cannot_escalate_without_scraped_evidence():
    out = good_output(flag="RED", flag_evidence_urls=["https://invented.example"],
                      eol_date={"value": "2028-04-01", "source_url": EOL_URL})
    a, _ = run(healthy(), out)
    assert a.flag is Flag.GREEN


def test_llm_may_escalate_with_evidence():
    out = good_output(flag="AMBER", flag_evidence_urls=[SEC_URL], flag_reason="Maintainers announced deprecation.")
    a, _ = run(healthy(), out)
    assert a.flag is Flag.AMBER and SEC_URL in a.flag_evidence_urls


def test_hallucinated_sources_are_dropped():
    out = good_output(
        latest_version={"value": "9.9", "source_url": "https://hallucinated.example"},
        vulnerabilities=[{"id": "CVE-2099-1", "severity": "critical", "summary": "x", "source_url": "https://fake"}],
    )
    a, _ = run(eol(), out)
    assert a.latest_version.value == "3.14.1"  # backfilled from deterministic fact
    assert a.latest_version.source_url == REL_URL
    assert not any(v.id == "CVE-2099-1" for v in a.vulnerabilities)
    assert any("dropped" in n for n in a.notes)


def test_provider_error_falls_back():
    a, _ = run(eol(), TimeoutError("api down"))
    assert a.analyzer == "rules" and a.flag is Flag.RED


def test_no_llm_means_rules_only():
    f = eol()
    a = LLMAnalyzer(None, S).analyze(f, rules.evaluate(f, TODAY, S), None, TODAY)
    assert a.analyzer == "rules"


def test_make_llm_client_without_keys():
    assert make_llm_client(Settings(llm_provider="anthropic"))[0] is None
    assert "OPENAI_API_KEY" in make_llm_client(Settings(llm_provider="openai"))[1]
    assert make_llm_client(Settings(llm_provider="none")) == (None, None)


def test_extract_json():
    assert extract_json('Sure! {"a": 1} hope that helps') == {"a": 1}


def test_settings_repr_hides_keys():
    s = Settings(anthropic_api_key="sk-secret", firecrawl_api_key="fc-secret")
    assert "secret" not in repr(s)
