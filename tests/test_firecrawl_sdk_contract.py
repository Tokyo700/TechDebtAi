"""Guards against SDK drift: the kwargs we pass must exist in the installed firecrawl-py,
and our scrape formats must survive the SDK's own request builder. No network."""
import inspect

import pytest

firecrawl = pytest.importorskip("firecrawl")
from firecrawl.v2.client import FirecrawlClient  # noqa: E402
from firecrawl.v2.methods.scrape import _prepare_scrape_request  # noqa: E402
from firecrawl.v2.types import ScrapeOptions  # noqa: E402

from techdebt_ai.collectors.firecrawl_collector import EXTRACT_SCHEMA  # noqa: E402


def params(fn):
    return set(inspect.signature(fn).parameters)


def test_constructor_and_method_kwargs_exist():
    assert {"api_key", "timeout", "max_retries"} <= params(firecrawl.Firecrawl.__init__)
    assert {"query", "limit", "timeout"} <= params(FirecrawlClient.search)
    assert {"url", "formats", "only_main_content", "timeout"} <= params(FirecrawlClient.scrape)
    for name in ("RateLimitError", "RequestTimeoutError", "FirecrawlError"):
        assert hasattr(firecrawl, name)
    assert firecrawl.RateLimitError.__name__ == "RateLimitError"  # collector matches on class name


def test_scrape_formats_accepted_by_sdk():
    fmt = ["markdown", {"type": "json", "schema": EXTRACT_SCHEMA, "prompt": "p"}]
    body = _prepare_scrape_request("https://endoflife.date/django",
                                   ScrapeOptions(formats=fmt, only_main_content=True, timeout=30000))
    assert body["url"] == "https://endoflife.date/django"
    kinds = [f if isinstance(f, str) else f.get("type") for f in body["formats"]]
    assert kinds == ["markdown", "json"]
    assert body["formats"][1]["schema"] == EXTRACT_SCHEMA
