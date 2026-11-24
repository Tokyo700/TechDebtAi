"""Offline fallback: assessments in a single JSON file (atomic writes)."""

from __future__ import annotations

import json
import logging
import os
import tempfile
import threading
from pathlib import Path

from pydantic import ValidationError

from techdebt_ai.memory.base import MemoryStore, MemoryUnavailableError
from techdebt_ai.schemas import Assessment

log = logging.getLogger(__name__)


class JsonFileMemoryStore(MemoryStore):
    def __init__(self, path: str | os.PathLike) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()

    # -- io ---------------------------------------------------------------
    def _load(self) -> dict[str, list[dict]]:
        if not self.path.exists():
            return {}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8") or "{}")
        except (OSError, json.JSONDecodeError) as e:
            raise MemoryUnavailableError(f"cannot read {self.path}: {e}") from e
        return data if isinstance(data, dict) else {}

    def _write(self, data: dict[str, list[dict]]) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".assessments-", suffix=".json")
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh, indent=2, default=str)
            os.replace(tmp, self.path)
        except OSError as e:
            raise MemoryUnavailableError(f"cannot write {self.path}: {e}") from e

    @staticmethod
    def _parse(items: list[dict]) -> list[Assessment]:
        out = []
        for item in items:
            try:
                out.append(Assessment.model_validate(item))
            except ValidationError as e:
                log.warning("skipping unreadable stored assessment: %s", e.errors()[0].get("msg"))
        return sorted(out, key=lambda a: a.assessed_at, reverse=True)

    # -- interface --------------------------------------------------------
    def save_assessment(self, assessment: Assessment) -> None:
        with self._lock:
            data = self._load()
            data.setdefault(assessment.tech_key, []).append(assessment.model_dump(mode="json"))
            self._write(data)

    def get_history(self, tech_key: str, limit: int = 10) -> list[Assessment]:
        return self._parse(self._load().get(tech_key, []))[:limit]

    def search(self, query: str, limit: int = 10) -> list[Assessment]:
        terms = [t for t in query.lower().split() if t]
        hits = []
        for items in self._load().values():
            for a in self._parse(items):
                blob = a.model_dump_json().lower()
                if all(t in blob for t in terms):
                    hits.append(a)
        hits.sort(key=lambda a: a.assessed_at, reverse=True)
        return hits[:limit]
