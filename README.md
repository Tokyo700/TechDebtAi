# TechDebt AI: Technology Debt Review Assistant

TechDebt AI is a quarterly review tool for engineering managers. You give it a list of technologies, such as `django 4.2`, `react 17`, `log4j 2.14` or `python 3.8`. For each one it:

1. **collects current public evidence** with Firecrawl: release notes, GitHub releases, end-of-life pages (endoflife.date first) and security advisories;
2. **recalls previous assessments** from Memento, or from a local JSON file when offline;
3. **computes deterministic risk signals** (EOL passed, no release in over 12 months, a major version or more behind, a critical CVE mentioned) and gives them to an LLM (Anthropic or OpenAI) as facts;
4. produces a **GREEN / AMBER / RED** flag with an evidence-based reason, a suggested action (upgrade / replace / monitor) and a priority. It also reports **what changed since last review**, for example "was AMBER, now RED because EOL for python 3.8 was 2024-10-07";
5. **saves the assessment back** to memory and writes a Markdown report.

Every value in the report links to a URL that Firecrawl actually scraped. If no evidence was found, the report says _insufficient data_. A technology with no usable evidence gets a fourth state, `UNKNOWN` (shown as "INSUFFICIENT DATA"), not a guessed colour.

## Setup

```bash
cd techdebt-ai
python3.11 -m venv .venv && source .venv/bin/activate   # Python 3.11+
pip install -r requirements.txt && pip install -e .
cp .env.example .env    # then fill in keys
```

### Getting the API keys

| Key | Where | Notes |
|---|---|---|
| `FIRECRAWL_API_KEY` | <https://www.firecrawl.dev/app/api-keys> (sign up, then copy the `fc-…` key) | Without a key the SDK uses Firecrawl's rate-limited keyless tier. |
| `ANTHROPIC_API_KEY` | <https://console.anthropic.com/settings/keys> | Used when `LLM_PROVIDER=anthropic` (default model `claude-sonnet-5-5`). |
| `OPENAI_API_KEY` | <https://platform.openai.com/api-keys> | Used when `LLM_PROVIDER=openai`. Set `OPENAI_MODEL` to a model your account can use. |
| Memento | No key. `pip install memento-memory`, then set `MEMORY_BACKEND=memento` | Memento builds its own embedder and LLM client at start-up (by default it uses `sentence-transformers` plus `ANTHROPIC_API_KEY`). See its [README](https://pypi.org/project/memento-memory/). |

Keys are read only from the environment or `.env`. `.env` is git-ignored, and the `Settings` object hides keys from its `repr`. With `LLM_PROVIDER=none` or `--no-llm`, the app runs rules-only, so no LLM key is needed.

## Demo run

```bash
# CLI
techdebt review --file sample_techs.txt              # writes reports/review-<timestamp>.md
techdebt review -t "django 4.2" -t "log4j 2.14" --no-llm
techdebt history python                              # previous assessments from memory
techdebt search "CVE-2021-44228"

# UI
streamlit run techdebt_ai/app.py
```

`sample_techs.txt` holds six technologies, chosen to show all three flags. Two are healthy (Django 5.2 LTS, PostgreSQL 17), two are ageing (React 17, Spring Boot 3.3) and two are EOL or vulnerable (Python 3.8, Log4j 2.14). The actual flags depend on what the live sources say on the day you run it. Run it twice, change a version or wait a quarter, and the "Changed since last review" section fills in.

Example CLI output shape:

```
Memory: JsonFileMemoryStore · reviewing 6 technologies (≤4 pages each)
[1/6] django 5.2 …
...
🔴 RED                 python 3.8  → upgrade  (was AMBER, now RED because EOL for python 3.8 was 2024-10-07 (778 days ago))
🔴 RED                 log4j 2.14  → upgrade  (first review: RED)
🟠 AMBER               react 17    → upgrade  (no change since 2026-08-20 (AMBER))
🟢 GREEN               django 5.2  → none     (first review: GREEN)
Report written to reports/review-20261124-101500.md
```

The Streamlit page has a technology input box, a **Run review** button, flag counts, a **Changed since last review** section, colour-coded cards for each technology (with evidence, signals and sources), and a **Download Markdown report** button.

## Architecture

```mermaid
flowchart LR
    U[CLI / Streamlit] -->|techs| P[pipeline.ReviewPipeline]
    P --> C[collectors/firecrawl_collector]
    C -->|search + scrape<br/>cached, capped| FC[(Firecrawl API)]
    C -->|RawFindings<br/>facts + source URLs| P
    P -->|latest| M{{memory.MemoryStore}}
    M --- MS[memento_store<br/>memento-memory]
    M --- JS[json_store<br/>offline fallback]
    P --> R[analysis/rules<br/>deterministic signals + rule flag]
    R --> A[analysis/llm_analyzer<br/>explain + prioritise]
    A -->|JSON → Assessment<br/>retry once, then rules| LLM[(Anthropic / OpenAI)]
    A -->|grounding: drop unsourced claims,<br/>rule flag is the floor| D[analysis/diff]
    D --> P
    P -->|save_assessment| M
    P --> REP[report.py → Markdown]
```

### How the hybrid scoring works

* `analysis/rules.py` turns scraped facts into `Signal`s. Each signal is `triggered=True/False`, or `None` when there was no evidence, and carries a source URL. The rule flag is: **RED** if EOL has passed or a critical CVE is mentioned (and not explicitly ruled out for your version); **AMBER** if there has been no release in over 12 months or you are a major version or more behind; **GREEN** if nothing is triggered; **UNKNOWN** if there is no evidence.
* The LLM gets the signals, a rules-only baseline assessment, the scraped pages (URL, extracted facts and an excerpt) and the previous assessment. It must return JSON that validates against `schemas.Assessment`. On invalid output it is retried once with the validation error attached. If it fails twice, or the provider errors, the rules-only assessment is used and a note is added.
* After validation, `llm_analyzer.ground()` enforces three rules. Any claim or CVE whose `source_url` was not scraped this run is dropped and replaced with the deterministic fact or _insufficient data_. The LLM **cannot downgrade** the rule flag. It **may escalate** the flag only when it cites scraped URLs in `flag_evidence_urls`.

### Firecrawl usage (firecrawl-py 4.x, v2 API)

```python
fc = Firecrawl(api_key=..., timeout=..., max_retries=2)
fc.search(query, limit=3, timeout=30000)                 # -> SearchData.web[*].url
fc.scrape(url, formats=["markdown", {"type": "json", "schema": EXTRACT_SCHEMA, "prompt": ...}],
          only_main_content=True, timeout=30000)         # -> Document.markdown / .json / .metadata
```

Each technology gets 4 searches plus a direct `https://endoflife.date/<slug>` scrape. Pages are picked one per kind first (endoflife.date, release notes, GitHub releases, security advisories); if a page fails, the next result of the same kind replaces it. Leftover budget is filled round-robin. Pages are capped by `MAX_PAGES_PER_TECH` (default 4) and cached per run. A rate limit gets one backoff retry. Timeouts, empty or 4xx pages and other errors are recorded per technology and never stop the run. `fc.extract()` is not used because the SDK marks it deprecated. On endoflife.date pages the EOL date is read straight from the release table's security-support column, not from the extraction model, and extracted CVE IDs are kept only if they appear on the page. Set `FIRECRAWL_JSON_EXTRACT=false` to save credits: the app then uses markdown only and finds CVEs with a regex.

### Memento: what was assumed

"Memento" here means the [`memento-memory`](https://pypi.org/project/memento-memory/) package, version 0.1.0, a bitemporal knowledge graph on SQLite. Its documented API (`ingest` / `recall`) runs LLM entity extraction, so it cannot return a structured record exactly as stored. The adapter (`memory/memento_store.py`, the only file that imports Memento) therefore stores each assessment as JSON through the store's public but **undocumented** `verbatim` attribute:

| Interface | Memento call |
|---|---|
| `save_assessment` | `client.verbatim.store_text_only(json, conversation_id="techdebt-ai:<tech>", turn_number=<epoch>, source_type="techdebt_assessment", timestamp=...)` |
| `get_history` | `client.verbatim.get_by_conversation("techdebt-ai:<tech>")` |
| `search` | `client.verbatim.search(query, top_k)` (FTS5 + vector) |
| optional, `MEMENTO_INGEST_GRAPH=true` | `client.ingest(summary, conversation_id="techdebt-ai:<tech>:graph", ...)`, so MCP clients can `recall()` it |

If Memento cannot be imported or initialised, or a read or write fails, the pipeline falls back to the JSON store or carries on without history, and shows a warning. If you meant a different "Memento" (for example an MCP server or a hosted API), only `memento_store.py` needs to change.

## Tests

```bash
pytest
```

All tests run offline. Firecrawl, the LLM and Memento are faked. Two tests use the real installed libraries without network. `test_memento_real.py` runs the adapter against Memento's real `VerbatimStore` and SQLite, with a stub embedder. `test_firecrawl_sdk_contract.py` checks that the kwargs and `formats` we pass are accepted by the installed SDK's own request builder. The Streamlit page is smoke-tested with `streamlit.testing.AppTest`.

## Project layout

```
techdebt_ai/
  config.py              env vars, model names, thresholds
  schemas.py             TechInput, RawFindings, Assessment, ReviewReport (+ Signal, Claim, Diff)
  collectors/firecrawl_collector.py
  memory/base.py, memento_store.py, json_store.py
  analysis/rules.py      deterministic signals, rule flag, flag reconciliation
  analysis/llm_analyzer.py
  analysis/diff.py       new vs latest stored assessment
  pipeline.py, report.py, cli.py, app.py
tests/
```
