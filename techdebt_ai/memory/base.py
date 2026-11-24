"""The MemoryStore interface. Everything else talks to memory only through this."""

from __future__ import annotations

from abc import ABC, abstractmethod

from techdebt_ai.schemas import Assessment


class MemoryUnavailableError(RuntimeError):
    """Raised when the backing store cannot be reached or initialised."""


class MemoryStore(ABC):
    @abstractmethod
    def save_assessment(self, assessment: Assessment) -> None:
        """Persist one assessment. Must not mutate it."""

    @abstractmethod
    def get_history(self, tech_key: str, limit: int = 10) -> list[Assessment]:
        """Previous assessments for `tech_key`, newest first."""

    @abstractmethod
    def search(self, query: str, limit: int = 10) -> list[Assessment]:
        """Free-text search across stored assessments."""

    def latest(self, tech_key: str) -> Assessment | None:
        history = self.get_history(tech_key, limit=1)
        return history[0] if history else None

    @property
    def name(self) -> str:
        return type(self).__name__
