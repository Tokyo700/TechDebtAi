"""Collect current public information for one technology using Firecrawl.

Firecrawl calls used (firecrawl-py v4, v2 API):
  Firecrawl(api_key=..., timeout=..., max_retries=...)
  client.search(query, limit=N, timeout=ms)               -> SearchData (.web: [SearchResultWeb|Document])
  client.scrape(url, formats=[...], only_main_content=True, timeout=ms) -> Document
     formats = ["markdown", {"type": "json", "schema": ..., "prompt": ...}]   (JSON is optional)

`client.extract()` is deliberately NOT used: the SDK marks it deprecated.
Scrapes and searches are cached per collector instance (= per run), and the
number of pages scraped per technology is capped by `max_pages_per_tech`.
"""

from __future__ import annotations

import logging
import re
import time
from datetime import date, datetime
from typing import Any, Callable
from urllib.parse import urlparse

from packaging.version import InvalidVersion, Version
from pydantic import ValidationError

from techdebt_ai.config import Settings
from techdebt_ai.schemas import (
    CVEFact,
    ExtractedFacts,
    Fact,
    PageKind,
    RawFindings,
    SourcePage,
    TechInput,
    parse_iso_date,
)

log = logging.getLogger(__name__)

# endoflife.date product slugs for common names
EOL_SLUGS = {
    "node": "nodejs", "node.js": "nodejs", "nodejs": "nodejs",
    "spring boot": "spring-boot", "springboot": "spring-boot",
    "spring framework": "spring-framework", "spring": "spring-framework",
    "angularjs": "angularjs", "vue": "vue", "vue.js": "vue",
    "postgres": "postgresql", "postgresql": "postgresql",
    "java": "oracle-jdk", "jdk": "oracle-jdk", "openjdk": "openjdk-builds-from-oracle",
    ".net": "dotnet", "dotnet": "dotnet", "k8s": "kubernetes",
    "react": "react", "log4j": "log4j", "python": "python", "django": "django",
}

SKIP_DOMAINS = ("youtube.com", "reddit.com", "twitter.com", "x.com", "facebook.com", "linkedin.com", "quora.com")

CVE_RE = re.compile(r"\b(CVE-\d{4}-\d{4,7}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3})\b", re.I)
SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "moderate": 2, "low": 1}

EXTRACT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "latest_version": {"type": ["string", "null"], "description": "Newest stable release version number"},
        "latest_release_date": {"type": ["string", "null"], "description": "Date of the newest stable release, YYYY-MM-DD"},
        "eol_date_for_version_in_use": {"type": ["string", "null"], "description": (
            "End-of-life date for the version in use, YYYY-MM-DD: the date security support / security fixes end. "
            "NOT the end of active, mainstream or bugfix support; if both are listed, use the security support end date."
        )},
        "version_in_use_is_eol": {"type": ["boolean", "null"],
                                  "description": "True only if security support for the version in use has ended"},
        "cves": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "id": {"type": "string"},
                    "severity": {"type": ["string", "null"]},
                    "cvss": {"type": ["number", "null"]},
                    "affects_version_in_use": {"type": ["boolean", "null"]},
                    "summary": {"type": ["string", "null"]},
                },
                "required": ["id"],
            },
        },
    },
}


_EOL_COLUMNS = ("security support", "end of life", "eol", "support", "supported", "maintenance")
_TABLE_DATE_RE = re.compile(r"\((\d{1,2} [A-Za-z]{3,9} \d{4})\)")


def _cell_text(cell: str) -> str:
    return re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", cell).replace("<br>", " ").strip()


def parse_eol_table(markdown: str, version: str | None, today: date) -> tuple[date | None, bool | None]:
    """Read the release table on an endoflife.date page deterministically.

    Returns (eol date, is_eol) for the release row matching `version`, using the
    security-support / end-of-life column, never "active support".
    """
    if not version:
        return None, None
    want = version.strip().split(".")
    rows = [[c.strip() for c in line.strip().strip("|").split("|")]
            for line in markdown.splitlines() if line.strip().startswith("|")]
    header = next((r for r in rows if r and r[0].lower().startswith(("release", "version", "cycle"))), None)
    if not header:
        return None, None
    names = [_cell_text(h).lower() for h in header]
    col = next((names.index(n) for n in _EOL_COLUMNS if n in names), None)
    if col is None:
        return None, None
    best: tuple[int, list[str]] | None = None
    for r in rows:
        if len(r) <= col or r is header:
            continue
        m = re.match(r"[\d.]+", _cell_text(r[0]))
        if not m:
            continue
        parts = m.group(0).strip(".").split(".")
        if want[: len(parts)] == parts and (best is None or len(parts) > best[0]):
            best = (len(parts), r)
    if not best:
        return None, None
    cell = _cell_text(best[1][col])
    if dm := _TABLE_DATE_RE.search(cell):
        for fmt in ("%d %b %Y", "%d %B %Y"):
            try:
                d = datetime.strptime(dm.group(1), fmt).date()
                return d, d <= today
            except ValueError:
                pass
    low = cell.lower()
    if low.startswith(("ended", "no")):
        return None, True
    if low.startswith(("yes", "ends")):
        return None, False
    return None, None


def _host(url: str) -> str:
    return urlparse(url).netloc.lower().removeprefix("www.")


def classify(url: str, default: PageKind) -> PageKind:
    host, path = _host(url), urlparse(url).path.lower()
    if host == "endoflife.date":
        return PageKind.EOL
    if host == "github.com" and "/releases" in path:
        return PageKind.GITHUB
    if host == "github.com" and "/advisories" in path or host in {"nvd.nist.gov", "cve.org", "www.cve.org", "osv.dev", "security.snyk.io"}:
        return PageKind.SECURITY
    return default


def parse_version(v: str | None) -> Version | None:
    if not v:
        return None
    m = re.search(r"\d+(?:\.\d+)*", v)
    try:
        return Version(m.group(0)) if m else None
    except InvalidVersion:
        return None


class FirecrawlCollector:
    def __init__(
        self,
        settings: Settings,
        client: Any | None = None,
        today: Callable[[], date] = date.today,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.settings = settings
        self.today = today
        self._sleep = sleep
        if client is None:
            from firecrawl import Firecrawl  # imported lazily so tests never need network

            client = Firecrawl(
                api_key=settings.firecrawl_api_key,
                timeout=settings.firecrawl_timeout_ms / 1000 + 15,
                max_retries=2,
            )
        self.client = client
        self._scrape_cache: dict[str, tuple[SourcePage | None, str | None]] = {}
        self._search_cache: dict[str, list[tuple[str, str | None]]] = {}
        self.credits_used_estimate = 0

    # ------------------------------------------------------------ helpers
    def _call(self, fn: Callable[[], Any], what: str) -> Any:
        """Call Firecrawl, retrying once on rate limit. Raises on other failures."""
        for attempt in (1, 2):
            try:
                return fn()
            except Exception as e:  # noqa: BLE001
                name = type(e).__name__
                if name == "RateLimitError" and attempt == 1:
                    log.warning("Firecrawl rate limit on %s; backing off", what)
                    self._sleep(5)
                    continue
                raise

    def queries(self, tech: TechInput) -> list[tuple[PageKind, str]]:
        n, v = tech.name, tech.version or ""
        return [
            (PageKind.RELEASES, f"{n} official release notes changelog latest version"),
            (PageKind.GITHUB, f"{n} github releases"),
            # security before the EOL search: the direct endoflife.date scrape already covers EOL,
            # and with the default 4-page cap a fifth bucket would never be scraped
            (PageKind.SECURITY, f"{n} {v} security advisory CVE vulnerability".replace("  ", " ")),
            (PageKind.EOL, f"{n} {v} end of life support policy".replace("  ", " ")),
        ]

    def _search(self, query: str) -> list[tuple[str, str | None]]:
        if query in self._search_cache:
            return self._search_cache[query]
        data = self._call(
            lambda: self.client.search(
                query,
                limit=self.settings.search_results_per_query,
                timeout=self.settings.firecrawl_timeout_ms,
            ),
            f"search '{query}'",
        )
        results = []
        for item in (getattr(data, "web", None) or []):
            url = getattr(item, "url", None) or getattr(getattr(item, "metadata", None), "url", None)
            if url and not any(_host(url).endswith(d) for d in SKIP_DOMAINS):
                results.append((url, getattr(item, "title", None)))
        self._search_cache[query] = results
        return results

    def _scrape(self, tech: TechInput, url: str, kind: PageKind, title: str | None) -> tuple[SourcePage | None, str | None]:
        if url in self._scrape_cache:
            return self._scrape_cache[url]
        formats: list[Any] = ["markdown"]
        if self.settings.firecrawl_json_extract:
            formats.append({
                "type": "json",
                "schema": EXTRACT_SCHEMA,
                "prompt": (
                    f"Extract release, end-of-life and vulnerability facts about {tech.name}. "
                    f"The version in use is {tech.version or 'unknown'}. Today is {self.today().isoformat()}. "
                    "End-of-life means security support has ended; ending active/bugfix support alone is not EOL. "
                    "Only report values explicitly stated on this page; use null when absent. Dates as YYYY-MM-DD."
                ),
            })
        try:
            doc = self._call(
                lambda: self.client.scrape(
                    url, formats=formats, only_main_content=True, timeout=self.settings.firecrawl_timeout_ms
                ),
                f"scrape {url}",
            )
            self.credits_used_estimate += 5 if self.settings.firecrawl_json_extract else 1
        except Exception as e:  # noqa: BLE001
            result = (None, f"scrape failed for {url}: {type(e).__name__}: {str(e)[:200]}")
            self._scrape_cache[url] = result
            return result

        markdown = (getattr(doc, "markdown", None) or "").strip()
        extracted = None
        raw_json = getattr(doc, "json", None)
        if isinstance(raw_json, dict):
            try:
                extracted = ExtractedFacts.model_validate(raw_json)
            except ValidationError:
                extracted = None
        if extracted and extracted.cves and markdown:
            # the extraction model can invent IDs; keep only ones literally present on the page
            on_page = {m.group(1).upper() for m in CVE_RE.finditer(markdown)}
            extracted.cves = [c for c in extracted.cves
                              if isinstance(c, dict) and str(c.get("id", "")).strip().upper() in on_page]
        if _host(url) == "endoflife.date":
            # the release table is authoritative; the extraction model confuses active vs security support
            eol_d, is_eol = parse_eol_table(markdown, tech.version, self.today())
            if eol_d is not None or is_eol is not None:
                extracted = extracted or ExtractedFacts()
                extracted.eol_date_for_version_in_use = eol_d.isoformat() if eol_d else None
                extracted.version_in_use_is_eol = is_eol
        meta = getattr(doc, "metadata", None)
        status = getattr(meta, "status_code", None)
        if (status and int(status) >= 400) or (len(markdown) < 200 and not extracted):
            result = (None, f"empty or error page ({status or 'no content'}) at {url}")
            self._scrape_cache[url] = result
            return result

        page = SourcePage(
            url=url,
            title=getattr(meta, "title", None) or title,
            kind=classify(url, kind),
            markdown=markdown[: self.settings.max_markdown_chars],
            extracted=extracted,
        )
        self._scrape_cache[url] = (page, None)
        return page, None

    # ------------------------------------------------------------ main
    def candidate_urls(self, tech: TechInput, errors: list[str]) -> list[tuple[PageKind, str, str | None]]:
        slug = EOL_SLUGS.get(tech.name.lower(), tech.key)
        per_kind: list[list[tuple[PageKind, str, str | None]]] = [
            [(PageKind.EOL, f"https://endoflife.date/{slug}", None)]
        ]
        for kind, q in self.queries(tech):
            try:
                per_kind.append([(kind, u, t) for u, t in self._search(q)])
            except Exception as e:  # noqa: BLE001
                errors.append(f"search failed ('{q}'): {type(e).__name__}: {str(e)[:200]}")
        # round-robin so every kind gets a page before any kind gets a second one
        seen: set[str] = set()
        ordered = []
        for i in range(max((len(x) for x in per_kind), default=0)):
            for bucket in per_kind:
                if i < len(bucket) and bucket[i][1] not in seen:
                    seen.add(bucket[i][1])
                    ordered.append(bucket[i])
        return ordered

    def collect(self, tech: TechInput) -> RawFindings:
        findings = RawFindings(tech=tech)
        cap = max(1, self.settings.max_pages_per_tech)
        ordered = self.candidate_urls(tech, findings.errors)
        tried: set[str] = set()

        def attempt(kind: PageKind, url: str, title: str | None) -> bool:
            tried.add(url)
            page, err = self._scrape(tech, url, kind, title)
            if page:
                findings.pages.append(page)
            elif err:
                findings.errors.append(err)
            return page is not None

        # pass 1: one page per kind; if a kind's page fails, try that kind's next candidate
        by_kind: dict[PageKind, list[tuple[PageKind, str, str | None]]] = {}
        for c in ordered:
            by_kind.setdefault(c[0], []).append(c)
        for candidates in by_kind.values():
            for kind, url, title in candidates:
                if len(findings.pages) >= cap or attempt(kind, url, title):
                    break
        # pass 2: fill any remaining budget in round-robin order
        for kind, url, title in ordered:
            if len(findings.pages) >= cap:
                break
            if url not in tried:
                attempt(kind, url, title)
        merge_facts(findings, today=self.today())
        return findings


# ---------------------------------------------------------------- fact merging

def merge_facts(findings: RawFindings, today: date) -> RawFindings:
    """Combine per-page facts into single evidence-backed values."""
    pages = findings.pages

    # latest version: highest parseable version seen on any page
    best: tuple[Version, Fact] | None = None
    for p in pages:
        ex = p.extracted
        if ex and ex.latest_version and (v := parse_version(ex.latest_version)):
            if best is None or v > best[0]:
                best = (v, Fact(value=ex.latest_version.strip(), source_url=p.url))
    findings.latest_version = best[1] if best else None

    # latest release date: most recent non-future date
    best_d: tuple[date, Fact] | None = None
    for p in pages:
        d = parse_iso_date(p.extracted.latest_release_date) if p.extracted else None
        if d and d <= today and (best_d is None or d > best_d[0]):
            best_d = (d, Fact(value=d.isoformat(), source_url=p.url))
    findings.latest_release_date = best_d[1] if best_d else None

    # EOL: prefer dedicated EOL pages
    for p in sorted(pages, key=lambda p: p.kind != PageKind.EOL):
        ex = p.extracted
        if not ex:
            continue
        if findings.eol_date is None and (d := parse_iso_date(ex.eol_date_for_version_in_use)):
            findings.eol_date = Fact(value=d.isoformat(), source_url=p.url)
        if findings.is_eol is None and ex.version_in_use_is_eol is not None:
            findings.is_eol = Fact(value=str(ex.version_in_use_is_eol).lower(), source_url=p.url)
        if _host(p.url) == "endoflife.date" and ex.version_in_use_is_eol is not None:
            break  # the endoflife.date table answered; don't let other pages override it

    # CVEs: structured extraction first, keyword fallback second
    cves: dict[str, CVEFact] = {}

    def add(c: CVEFact) -> None:
        old = cves.get(c.id)
        if old is None or SEVERITY_ORDER.get((c.severity or "").lower(), 0) > SEVERITY_ORDER.get((old.severity or "").lower(), 0):
            cves[c.id] = c

    for p in pages:
        for raw in (p.extracted.cves if p.extracted else []):
            if not isinstance(raw, dict) or not CVE_RE.fullmatch(str(raw.get("id", "")).strip()):
                continue
            sev = (raw.get("severity") or "").lower() or None
            cvss = raw.get("cvss") if isinstance(raw.get("cvss"), (int, float)) else None
            if sev is None and cvss is not None:
                sev = "critical" if cvss >= 9 else "high" if cvss >= 7 else "medium" if cvss >= 4 else "low"
            add(CVEFact(
                id=str(raw["id"]).strip().upper(), severity=sev, cvss=cvss,
                affects_version_in_use=raw.get("affects_version_in_use"),
                summary=raw.get("summary"), source_url=p.url,
            ))
        if p.kind == PageKind.SECURITY:
            for m in CVE_RE.finditer(p.markdown):
                window = p.markdown[max(0, m.start() - 150): m.end() + 150].lower()
                sev = next((s for s in ("critical", "high") if s in window), None)
                if m.group(1).upper() not in cves:
                    add(CVEFact(id=m.group(1).upper(), severity=sev, summary="(keyword match on page)", source_url=p.url))
    findings.cves = list(cves.values())
    return findings
