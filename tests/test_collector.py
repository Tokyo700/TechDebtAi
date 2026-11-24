from datetime import date

from techdebt_ai.collectors.firecrawl_collector import FirecrawlCollector, classify
from techdebt_ai.config import Settings
from techdebt_ai.schemas import PageKind, TechInput
from tests.fakes import FILLER, FakeFirecrawl, RateLimitError, doc

TODAY = date(2026, 11, 24)
EOL = "https://endoflife.date/django"
REL = "https://docs.djangoproject.com/en/dev/releases/"
GH = "https://github.com/django/django/releases"
SEC = "https://nvd.nist.gov/vuln/search?q=django"


def make(pages=None, fail=None, **settings):
    client = FakeFirecrawl(
        search_map={
            "release notes": [REL, "https://www.youtube.com/watch?v=x"],
            "github": [GH],
            "end of life": [EOL],  # duplicate of the direct EOL url -> deduped
            "security": [SEC],
        },
        pages=pages if pages is not None else {
            EOL: doc("# Django" + FILLER, json={"eol_date_for_version_in_use": "2026-04-30", "version_in_use_is_eol": True, "latest_version": "5.2"}),
            REL: doc("# Releases" + FILLER, json={"latest_version": "6.0.1", "latest_release_date": "2026-11-05"}),
            GH: doc("# GH" + FILLER, json={"latest_version": "6.0", "latest_release_date": "2027-01-01"}),  # future date ignored
            SEC: doc("CVE-2025-1111 critical SQL injection. CVE-2025-2222 RCE." + FILLER, json={"cves": [{"id": "CVE-2025-2222", "cvss": 9.8, "affects_version_in_use": True}, {"id": "not-a-cve"}]}),
        },
        fail=fail,
    )
    s = Settings(**{"max_pages_per_tech": 4, **settings})
    return FirecrawlCollector(s, client=client, today=lambda: TODAY, sleep=lambda _: None), client


def test_collect_merges_facts_with_sources():
    c, client = make()
    f = c.collect(TechInput(name="django", version="4.2"))
    assert {p.url for p in f.pages} == {EOL, REL, GH, SEC}
    assert not any("youtube" in u for u in client.scrape_calls)
    assert f.latest_version.value == "6.0.1" and f.latest_version.source_url == REL
    assert f.latest_release_date.value == "2026-11-05"
    assert f.eol_date.value == "2026-04-30" and f.eol_date.source_url == EOL
    assert f.is_eol.value == "true"
    by_id = {c.id: c for c in f.cves}
    assert by_id["CVE-2025-2222"].severity == "critical"  # derived from CVSS
    assert by_id["CVE-2025-1111"].severity == "critical"  # keyword fallback on security page
    assert "NOT-A-CVE" not in by_id
    assert all(cv.source_url in f.source_urls for cv in f.cves)


def test_extracted_cve_not_on_page_is_dropped():
    pages = {
        EOL: doc("# Django" + FILLER, json={"cves": [{"id": "CVE-2026-1234", "severity": "high"}]}),
        REL: doc("# Releases" + FILLER), GH: doc("# GH" + FILLER), SEC: doc("# Advisories" + FILLER),
    }
    c, _ = make(pages=pages)
    f = c.collect(TechInput(name="django", version="5.2"))
    assert f.cves == []


def test_page_cap_respected():
    c, client = make(max_pages_per_tech=2)
    f = c.collect(TechInput(name="django", version="4.2"))
    assert len(f.pages) == 2
    assert len(client.scrape_calls) == 2


def test_scrape_cache_within_run():
    c, client = make()
    c.collect(TechInput(name="django", version="4.2"))
    n_scrape, n_search = len(client.scrape_calls), len(client.search_calls)
    c.collect(TechInput(name="django", version="4.2"))
    assert len(client.scrape_calls) == n_scrape
    assert len(client.search_calls) == n_search


def test_failures_are_recorded_not_raised():
    c, _ = make(fail={
        "github": [TimeoutError("search timed out")],
        REL: [RuntimeError("boom")],
    })
    f = c.collect(TechInput(name="django", version="4.2"))
    assert any("search failed" in e for e in f.errors)
    assert any("scrape failed" in e and REL in e for e in f.errors)
    assert f.pages  # other pages still collected


def test_rate_limit_retried_once():
    c, client = make(fail={EOL: [RateLimitError("429")]})
    f = c.collect(TechInput(name="django", version="4.2"))
    assert EOL in {p.url for p in f.pages}
    assert client.scrape_calls.count(EOL) == 2


def test_empty_pages_mean_no_evidence():
    c, _ = make(pages={})
    f = c.collect(TechInput(name="obscurelib", version="1.0"))
    assert f.pages == [] and not f.has_evidence
    assert f.latest_version is None and f.cves == []
    assert any("empty or error page" in e for e in f.errors)


def test_classify():
    assert classify("https://endoflife.date/x", PageKind.OTHER) is PageKind.EOL
    assert classify("https://github.com/a/b/releases/tag/v1", PageKind.OTHER) is PageKind.GITHUB
    assert classify("https://github.com/advisories/GHSA-x", PageKind.OTHER) is PageKind.SECURITY
    assert classify("https://example.com", PageKind.RELEASES) is PageKind.RELEASES


EOL_TABLE = """
| Release | Python | Released | Active Support | Security Support | Latest |
| --- | --- | --- | --- | --- | --- |
| 6.1 | 3.12 | (05 Aug 2026) | Ends<br> in 5 months <br>(30 Apr 2027) | Ends<br> in 1 year <br>(31 Dec 2027) | 6.1.3 |
| 5.2 (LTS) | 3.10 | (02 Apr 2025) | Ended<br> 11 months ago <br>(03 Dec 2025) | Ends<br> in 1 year <br>(30 Apr 2028) | [5.2.19](https://x/ "n")<br>(03 Nov 2026) |
| 4.2 (LTS) | 3.8 | (03 Apr 2023) | Ended<br> (04 Dec 2023) | Ended<br> 7 months ago <br>(07 Apr 2026) | 4.2.30 |
"""


def test_parse_eol_table_uses_security_support_column():
    from techdebt_ai.collectors.firecrawl_collector import parse_eol_table
    assert parse_eol_table(EOL_TABLE, "5.2", TODAY) == (date(2028, 4, 30), False)
    assert parse_eol_table(EOL_TABLE, "4.2.11", TODAY) == (date(2026, 4, 7), True)
    assert parse_eol_table(EOL_TABLE, "3.0", TODAY) == (None, None)
    supported = "| Release | Released | Supported | Latest |\n| --- | --- | --- | --- |\n| 2 | (12 Jul 2014) | Yes | 2.26.1 |\n"
    assert parse_eol_table(supported, "2.14", TODAY) == (None, False)
    assert parse_eol_table("no table here", "5.2", TODAY) == (None, None)


def test_security_page_fits_within_page_cap():
    other_eol = "https://example.com/django-eol"
    c, client = make()
    client.search_map["end of life"] = [other_eol]
    client.pages[other_eol] = doc("# EOL" + FILLER)
    f = c.collect(TechInput(name="django", version="4.2"))
    assert SEC in {p.url for p in f.pages}
    assert other_eol not in client.scrape_calls


def test_failed_page_is_replaced_by_same_kind():
    sec2 = "https://example.com/advisory-2"
    c, client = make()
    client.search_map["security"] = [SEC, sec2]
    client.search_map["release notes"] = [REL, "https://example.com/changelog"]
    client.pages[SEC] = doc("", status=404)
    client.pages[sec2] = doc("CVE-2025-3333 critical" + FILLER)
    f = c.collect(TechInput(name="django", version="4.2"))
    assert sec2 in {p.url for p in f.pages}
    assert "https://example.com/changelog" not in client.scrape_calls
