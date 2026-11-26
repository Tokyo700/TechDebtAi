from datetime import date, datetime, timedelta, timezone

from techdebt_ai.analysis import rules
from techdebt_ai.analysis.diff import compute_diff
from techdebt_ai.config import Settings
from techdebt_ai.schemas import Action, Flag
from tests.factories import SEC_URL, ageing, eol, findings, healthy

TODAY = date(2026, 11, 24)
S = Settings()


def flag_of(f):
    return rules.rule_flag(rules.evaluate(f, TODAY, S), f.has_evidence)


def fired(f):
    return {s.name for s in rules.evaluate(f, TODAY, S) if s.triggered}


def test_three_flags():
    assert flag_of(healthy()) is Flag.GREEN
    assert flag_of(ageing()) is Flag.AMBER and fired(ageing()) == {rules.MAJOR_BEHIND}
    assert flag_of(eol()) is Flag.RED and rules.EOL_PASSED in fired(eol())


def test_stale_release_is_amber():
    f = healthy(released="2025-01-01")
    assert fired(f) == {rules.STALE_RELEASE}
    assert flag_of(f) is Flag.AMBER


def test_critical_cve_is_red_unless_ruled_out():
    assert flag_of(healthy(cves=[("CVE-2021-44228", "critical")])) is Flag.RED
    f = healthy(cves=[("CVE-2021-44228", "critical")])
    f.cves[0].affects_version_in_use = False
    assert flag_of(f) is Flag.GREEN
    assert flag_of(healthy(cves=[("CVE-2024-1", "high")])) is Flag.GREEN


def test_no_evidence_is_unknown_not_green():
    assert flag_of(findings(pages=False)) is Flag.UNKNOWN
    # pages scraped but nothing extractable -> still unknown
    assert flag_of(findings()) is Flag.UNKNOWN
    sigs = rules.evaluate(findings(), TODAY, S)
    assert all(s.triggered is None and "insufficient data" in s.detail for s in sigs if s.name != rules.MAJOR_BEHIND)


def test_signals_carry_sources():
    for s in rules.evaluate(eol(), TODAY, S):
        if s.triggered:
            assert s.source_url


def test_reconcile_flag():
    scraped = {SEC_URL}
    assert rules.reconcile_flag(Flag.RED, Flag.GREEN, [], scraped)[0] is Flag.RED  # no downgrade
    assert rules.reconcile_flag(Flag.GREEN, Flag.RED, [], scraped)[0] is Flag.GREEN  # no evidence
    assert rules.reconcile_flag(Flag.GREEN, Flag.RED, ["https://made.up"], scraped)[0] is Flag.GREEN
    assert rules.reconcile_flag(Flag.GREEN, Flag.AMBER, [SEC_URL], scraped)[0] is Flag.AMBER
    assert rules.reconcile_flag(Flag.UNKNOWN, Flag.RED, [SEC_URL], scraped)[0] is Flag.UNKNOWN


def test_version_gap():
    assert rules.version_gap("17", "19.2") == "2 major version(s) behind (17 -> 19.2)"
    assert rules.version_gap("3.8", "3.14") == "6 minor version(s) behind (3.8 -> 3.14)"
    assert rules.version_gap("5.2", "5.2") == "up to date"
    assert rules.version_gap(None, "1") == "insufficient data"


def test_deterministic_assessment_is_fully_sourced():
    f = eol(cves=[("CVE-2024-9", "critical")])
    a = rules.deterministic_assessment(f, rules.evaluate(f, TODAY, S), TODAY)
    assert a.flag is Flag.RED and a.priority == 1 and a.suggested_action is Action.UPGRADE
    for c in (a.latest_version, a.last_release_date, a.eol_date, a.maintenance_activity):
        assert c.source_url in f.source_urls
    assert a.flag_evidence_urls and set(a.flag_evidence_urls) <= f.source_urls


def _assess(f, days=0):
    a = rules.deterministic_assessment(f, rules.evaluate(f, TODAY, S), TODAY)
    a.assessed_at = datetime(2026, 8, 1, tzinfo=timezone.utc) + timedelta(days=days)
    return a


def test_diff_first_review():
    d = compute_diff(None, _assess(healthy()))
    assert d.is_first_review and not d.flag_changed and d.summary == "first review: GREEN"


def test_diff_amber_to_red_explains_why():
    old = _assess(findings(version="3.8", latest="3.14.1", released="2026-10-10", eol="2027-10-07"))
    old.signals.append(rules.Signal(name=rules.MAJOR_BEHIND, triggered=True, detail="behind"))
    old.flag = Flag.AMBER
    new = _assess(eol(), days=90)
    d = compute_diff(old, new)
    assert d.flag_changed and d.summary.startswith("was AMBER, now RED because EOL")
    assert any("EOL" in r for r in d.new_risks)


def test_diff_no_change_and_resolved():
    a, b = _assess(healthy()), _assess(healthy(), days=90)
    assert compute_diff(a, b).summary.startswith("no change since")
    old = _assess(healthy(cves=[("CVE-2024-1", "high")]))
    d = compute_diff(old, b)
    assert not d.flag_changed and d.resolved_risks == ["CVE-2024-1 (high)"]


def test_diff_failed_recheck_is_not_resolved():
    old = _assess(eol(cves=[("CVE-2020-15801", "critical")]))
    d = compute_diff(old, _assess(findings(pages=False), days=90))
    assert d.flag_changed and d.new_flag is Flag.UNKNOWN
    assert d.resolved_risks == [] and d.new_risks == []
    assert d.summary == "could not be re-checked (insufficient data); last known: RED on 2026-08-01"
    assert "resolved" not in d.summary
