"""Configuration: environment variables, model names and thresholds.

API keys are read from the environment (populated from `.env` by python-dotenv)
and are excluded from `repr()` so they never end up in logs.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

INSUFFICIENT_DATA = "insufficient data"


def _bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int) -> int:
    raw = os.getenv(name)
    try:
        return int(raw) if raw else default
    except ValueError:
        return default


@dataclass(frozen=True)
class Settings:
    # --- secrets (never printed) ---
    firecrawl_api_key: str | None = field(default=None, repr=False)
    anthropic_api_key: str | None = field(default=None, repr=False)
    openai_api_key: str | None = field(default=None, repr=False)

    # --- LLM ---
    llm_provider: str = "anthropic"  # "anthropic" | "openai" | "none"
    anthropic_model: str = "claude-sonnet-5-5"
    openai_model: str = "gpt-4.1-mini"
    llm_max_tokens: int = 2000

    # --- memory ---
    memory_backend: str = "json"  # "memento" | "json"
    json_store_path: Path = Path("data/assessments.json")
    memento_db_path: str | None = None
    memento_ingest_graph: bool = False

    # --- Firecrawl budget / behaviour ---
    max_pages_per_tech: int = 4
    search_results_per_query: int = 3
    firecrawl_timeout_ms: int = 30_000
    firecrawl_json_extract: bool = True
    max_markdown_chars: int = 6_000  # per page, sent to the LLM

    # --- deterministic thresholds ---
    stale_release_days: int = 365
    major_versions_behind: int = 1

    @classmethod
    def from_env(cls, env_file: str | os.PathLike | None = None) -> "Settings":
        load_dotenv(env_file, override=False)
        return cls(
            firecrawl_api_key=os.getenv("FIRECRAWL_API_KEY") or None,
            anthropic_api_key=os.getenv("ANTHROPIC_API_KEY") or None,
            openai_api_key=os.getenv("OPENAI_API_KEY") or None,
            llm_provider=(os.getenv("LLM_PROVIDER") or "anthropic").strip().lower(),
            anthropic_model=os.getenv("ANTHROPIC_MODEL") or cls.anthropic_model,
            openai_model=os.getenv("OPENAI_MODEL") or cls.openai_model,
            llm_max_tokens=_int("LLM_MAX_TOKENS", cls.llm_max_tokens),
            memory_backend=(os.getenv("MEMORY_BACKEND") or "json").strip().lower(),
            json_store_path=Path(os.getenv("JSON_STORE_PATH") or cls.json_store_path),
            memento_db_path=os.getenv("MEMENTO_DB_PATH") or None,
            memento_ingest_graph=_bool("MEMENTO_INGEST_GRAPH", False),
            max_pages_per_tech=_int("MAX_PAGES_PER_TECH", cls.max_pages_per_tech),
            search_results_per_query=_int("SEARCH_RESULTS_PER_QUERY", cls.search_results_per_query),
            firecrawl_timeout_ms=_int("FIRECRAWL_TIMEOUT_MS", cls.firecrawl_timeout_ms),
            firecrawl_json_extract=_bool("FIRECRAWL_JSON_EXTRACT", True),
            max_markdown_chars=_int("MAX_MARKDOWN_CHARS", cls.max_markdown_chars),
            stale_release_days=_int("STALE_RELEASE_DAYS", cls.stale_release_days),
            major_versions_behind=_int("MAJOR_VERSIONS_BEHIND", cls.major_versions_behind),
        )
