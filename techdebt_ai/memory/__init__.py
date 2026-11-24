"""Memory layer: the MemoryStore interface plus Memento and JSON backends."""

from __future__ import annotations

import logging

from techdebt_ai.config import Settings
from techdebt_ai.memory.base import MemoryStore, MemoryUnavailableError
from techdebt_ai.memory.json_store import JsonFileMemoryStore

log = logging.getLogger(__name__)

__all__ = ["MemoryStore", "MemoryUnavailableError", "JsonFileMemoryStore", "build_memory_store"]


def build_memory_store(settings: Settings) -> tuple[MemoryStore, str | None]:
    """Return (store, warning). Falls back to JSON if Memento is unavailable."""
    if settings.memory_backend == "memento":
        from techdebt_ai.memory.memento_store import MementoMemoryStore

        try:
            return (
                MementoMemoryStore(settings.memento_db_path, settings.memento_ingest_graph),
                None,
            )
        except MemoryUnavailableError as e:
            warning = f"Memento unavailable ({e}); falling back to JSON store at {settings.json_store_path}"
            log.warning(warning)
            return JsonFileMemoryStore(settings.json_store_path), warning
    return JsonFileMemoryStore(settings.json_store_path), None
