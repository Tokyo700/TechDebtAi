"""Build RawFindings fixtures for rules/analyzer/pipeline tests."""

from techdebt_ai.schemas import CVEFact, Fact, PageKind, RawFindings, SourcePage, TechInput

EOL_URL = "https://endoflife.date/x"
REL_URL = "https://example.org/releases"
SEC_URL = "https://nvd.nist.gov/x"


def findings(name="x", version="1.0", latest=None, released=None, eol=None, cves=(), pages=True, security_page=False):
    tech = TechInput(name=name, version=version)
    f = RawFindings(tech=tech)
    if pages:
        f.pages = [SourcePage(url=EOL_URL, kind=PageKind.EOL, markdown="eol"),
                   SourcePage(url=REL_URL, kind=PageKind.RELEASES, markdown="releases")]
        if security_page or cves:
            f.pages.append(SourcePage(url=SEC_URL, kind=PageKind.SECURITY, markdown="sec"))
    if latest:
        f.latest_version = Fact(value=latest, source_url=REL_URL)
    if released:
        f.latest_release_date = Fact(value=released, source_url=REL_URL)
    if eol:
        f.eol_date = Fact(value=eol, source_url=EOL_URL)
    f.cves = [CVEFact(id=c, severity=s, source_url=SEC_URL) for c, s in cves]
    return f


def healthy(**kw):
    return findings(**{"version": "5.2", "latest": "5.2.1", "released": "2026-11-01", "eol": "2028-04-01", "security_page": True, **kw})


def ageing(**kw):
    return findings(**{"version": "17", "latest": "19.2", "released": "2026-10-01", "eol": None, "security_page": True, **kw})


def eol(**kw):
    return findings(**{"version": "3.8", "latest": "3.14.1", "released": "2026-10-10", "eol": "2024-10-07", **kw})
