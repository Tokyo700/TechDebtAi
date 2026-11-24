"""Offline fakes that mimic the firecrawl-py v4 return types (SearchData / Document)."""

from __future__ import annotations

from types import SimpleNamespace


def web(url, title=None):
    return SimpleNamespace(url=url, title=title, description=None)


def doc(markdown="", json=None, title=None, status=200):
    return SimpleNamespace(markdown=markdown, json=json, metadata=SimpleNamespace(title=title, status_code=status))


class RateLimitError(Exception):
    """Same class name as firecrawl.RateLimitError (the collector matches on name)."""


class FakeFirecrawl:
    def __init__(self, search_map=None, pages=None, fail=None):
        self.search_map = search_map or {}  # substring of query -> [urls]
        self.pages = pages or {}  # url -> doc(...)
        self.fail = fail or {}  # url or query substring -> list of exceptions to raise in order
        self.search_calls: list[str] = []
        self.scrape_calls: list[str] = []

    def _maybe_fail(self, key):
        for k, errs in self.fail.items():
            if k in key and errs:
                raise errs.pop(0)

    def search(self, query, limit=5, timeout=None):
        self.search_calls.append(query)
        self._maybe_fail(query)
        urls = []
        for k, v in self.search_map.items():
            if k in query:
                urls.extend(v)
        return SimpleNamespace(web=[web(u) for u in urls[:limit]])

    def scrape(self, url, formats=None, only_main_content=True, timeout=None):
        self.scrape_calls.append(url)
        self._maybe_fail(url)
        if url not in self.pages:
            return doc(markdown="", status=404)
        return self.pages[url]


FILLER = "\n" + ("Lorem ipsum release notes text. " * 10)
