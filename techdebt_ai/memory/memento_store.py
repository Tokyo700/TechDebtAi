"""Adapter for Memento (`pip install memento-memory`, `from memento import MemoryStore`).

This is the ONLY file that knows Memento's API. Verified against memento-memory 0.1.0.

ASSUMPTIONS (read these if Memento behaves differently):
1. "Memento" = the `memento-memory` PyPI package (a bitemporal knowledge graph on SQLite).
2. Its documented API (`ingest`, `recall`) runs LLM entity extraction, so it cannot
   return a stored record byte-for-byte. We therefore persist each assessment as
   JSON through the store's public-but-undocumented `verbatim` attribute:
     - save:    client.verbatim.store_text_only(text, conversation_id, turn_number,
                                                participant, source_type, timestamp)
     - history: client.verbatim.get_by_conversation(conversation_id)  (ordered by turn_number)
     - search:  client.verbatim.search(query, top_k)                  (hybrid FTS5 + vector)
   One "conversation" per technology: conversation_id = "techdebt-ai:<tech_key>",
   turn_number = assessment epoch seconds (gives chronological order).
3. Optional (`MEMENTO_INGEST_GRAPH=true`): a one-sentence summary is also sent to
   `client.ingest(...)` under a separate conversation id so it shows up in the
   knowledge graph / `recall()` for MCP clients. This costs LLM calls in Memento.
4. `MemoryStore()` builds an embedder and an LLM client at construction time, so
   it needs Memento's own provider env vars (e.g. ANTHROPIC_API_KEY). Any failure
   there is surfaced as MemoryUnavailableError and the app falls back to JSON.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from techdebt_ai.memory.base import MemoryStore, MemoryUnavailableError
from techdebt_ai.schemas import Assessment

log = logging.getLogger(__name__)

CONV_PREFIX = "techdebt-ai:"
GRAPH_SUFFIX = ":graph"
SOURCE_TYPE = "techdebt_assessment"


class MementoMemoryStore(MemoryStore):
    def __init__(
        self,
        db_path: str | None = None,
        ingest_graph: bool = False,
        client: Any | None = None,
    ) -> None:
        self.ingest_graph = ingest_graph
        if client is not None:
            self.client = client
            return
        try:
            from memento import MemoryStore as MementoClient  # type: ignore
            from memento import MementoConfig  # type: ignore
        except ImportError as e:
            raise MemoryUnavailableError("memento-memory is not installed (pip install memento-memory)") from e
        try:
            cfg = MementoConfig()
            if db_path:
                cfg.db_path = Path(db_path).expanduser()
            self.client = MementoClient(cfg)
        except Exception as e:  # noqa: BLE001 - any init failure means "unavailable"
            raise MemoryUnavailableError(f"Memento failed to initialise: {e}") from e

    @staticmethod
    def _conv(tech_key: str) -> str:
        return f"{CONV_PREFIX}{tech_key}"

    @staticmethod
    def _parse(text: str) -> Assessment | None:
        try:
            return Assessment.model_validate(json.loads(text))
        except (json.JSONDecodeError, ValidationError, TypeError):
            return None

    def save_assessment(self, assessment: Assessment) -> None:
        payload = assessment.model_dump_json()
        try:
            self.client.verbatim.store_text_only(
                text=payload,
                conversation_id=self._conv(assessment.tech_key),
                turn_number=int(assessment.assessed_at.timestamp()),
                participant="techdebt-ai",
                source_type=SOURCE_TYPE,
                timestamp=assessment.assessed_at.isoformat(),
            )
        except Exception as e:  # noqa: BLE001
            raise MemoryUnavailableError(f"Memento save failed: {e}") from e

        if self.ingest_graph:
            summary = (
                f"Technology {assessment.name} version {assessment.version_in_use or 'unknown'} "
                f"was assessed {assessment.flag.value} on {assessment.assessed_at.date()}: "
                f"{assessment.flag_reason}"
            )
            try:
                self.client.ingest(
                    summary,
                    conversation_id=self._conv(assessment.tech_key) + GRAPH_SUFFIX,
                    source_type=SOURCE_TYPE,
                    timestamp=assessment.assessed_at.isoformat(),
                )
            except Exception as e:  # noqa: BLE001 - graph enrichment is best-effort
                log.warning("Memento graph ingest failed (assessment itself was saved): %s", e)

    def get_history(self, tech_key: str, limit: int = 10) -> list[Assessment]:
        try:
            chunks = self.client.verbatim.get_by_conversation(self._conv(tech_key))
        except Exception as e:  # noqa: BLE001
            raise MemoryUnavailableError(f"Memento read failed: {e}") from e
        parsed = [a for a in (self._parse(c.text) for c in chunks) if a is not None]
        parsed.sort(key=lambda a: a.assessed_at, reverse=True)
        return parsed[:limit]

    def search(self, query: str, limit: int = 10) -> list[Assessment]:
        try:
            chunks = self.client.verbatim.search(query, top_k=limit * 3)
        except Exception as e:  # noqa: BLE001
            raise MemoryUnavailableError(f"Memento search failed: {e}") from e
        out: list[Assessment] = []
        for c in chunks:
            conv = getattr(c, "conversation_id", "") or ""
            if not conv.startswith(CONV_PREFIX) or conv.endswith(GRAPH_SUFFIX):
                continue
            a = self._parse(c.text)
            if a is not None:
                out.append(a)
        return out[:limit]
