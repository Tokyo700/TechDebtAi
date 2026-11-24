from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import pytest

from techdebt_ai.config import Settings
from techdebt_ai.memory import JsonFileMemoryStore, MemoryUnavailableError, build_memory_store
from techdebt_ai.memory.memento_store import CONV_PREFIX, MementoMemoryStore
from techdebt_ai.schemas import Assessment, Flag

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)


def mk(key="django", flag=Flag.GREEN, days=0, reason="ok"):
    return Assessment(tech_key=key, name=key, flag=flag, flag_reason=reason, assessed_at=T0 + timedelta(days=days))


# ---------------------------------------------------------------- JSON store

def test_json_store_roundtrip_newest_first(tmp_path):
    store = JsonFileMemoryStore(tmp_path / "a.json")
    assert store.get_history("django") == []
    store.save_assessment(mk(days=0, flag=Flag.GREEN))
    store.save_assessment(mk(days=90, flag=Flag.AMBER))
    store.save_assessment(mk("react", days=10))
    hist = store.get_history("django")
    assert [a.flag for a in hist] == [Flag.AMBER, Flag.GREEN]
    assert store.latest("django").flag is Flag.AMBER
    assert store.get_history("django", limit=1)[0].flag is Flag.AMBER


def test_json_store_search(tmp_path):
    store = JsonFileMemoryStore(tmp_path / "a.json")
    store.save_assessment(mk("log4j", Flag.RED, reason="Critical CVE-2021-44228"))
    store.save_assessment(mk("react", Flag.GREEN, reason="fine"))
    assert [a.tech_key for a in store.search("cve-2021-44228")] == ["log4j"]


def test_json_store_corrupt_file_raises_unavailable(tmp_path):
    p = tmp_path / "a.json"
    p.write_text("{not json")
    with pytest.raises(MemoryUnavailableError):
        JsonFileMemoryStore(p).get_history("x")


# ------------------------------------------------------- Memento adapter (fake)

@dataclass
class Chunk:
    text: str
    conversation_id: str
    turn_number: int


class FakeVerbatim:
    """Mimics memento.verbatim_store.VerbatimStore (memento-memory 0.1.0)."""

    def __init__(self):
        self.rows: list[Chunk] = []

    def store_text_only(self, text, conversation_id="", turn_number=0, participant="", source_type="conversation", timestamp=None):
        self.rows.append(Chunk(text, conversation_id, turn_number))
        return f"id{len(self.rows)}"

    def get_by_conversation(self, conversation_id):
        return sorted((r for r in self.rows if r.conversation_id == conversation_id), key=lambda r: r.turn_number)

    def search(self, query, top_k=10):
        return [r for r in self.rows if query.lower() in r.text.lower()][:top_k]


class FakeMemento:
    def __init__(self):
        self.verbatim = FakeVerbatim()
        self.ingested: list[tuple[str, dict]] = []

    def ingest(self, text, **kw):
        self.ingested.append((text, kw))


def test_memento_adapter_save_history_search():
    client = FakeMemento()
    store = MementoMemoryStore(client=client, ingest_graph=True)
    store.save_assessment(mk(days=0, flag=Flag.AMBER))
    store.save_assessment(mk(days=30, flag=Flag.RED, reason="EOL passed"))
    assert client.verbatim.rows[0].conversation_id == CONV_PREFIX + "django"
    assert [a.flag for a in store.get_history("django")] == [Flag.RED, Flag.AMBER]
    assert [a.flag for a in store.search("EOL passed")] == [Flag.RED]
    # graph enrichment uses a separate conversation so history stays clean
    assert client.ingested and client.ingested[0][1]["conversation_id"].endswith(":graph")


def test_memento_adapter_wraps_errors():
    class Broken:
        class verbatim:  # noqa: N801
            @staticmethod
            def get_by_conversation(_):
                raise RuntimeError("db locked")

    with pytest.raises(MemoryUnavailableError):
        MementoMemoryStore(client=Broken()).get_history("x")


def test_build_memory_store_falls_back_when_memento_missing(tmp_path, monkeypatch):
    import techdebt_ai.memory.memento_store as ms

    def boom(*a, **k):
        raise MemoryUnavailableError("not installed")

    monkeypatch.setattr(ms.MementoMemoryStore, "__init__", boom)
    store, warning = build_memory_store(Settings(memory_backend="memento", json_store_path=tmp_path / "x.json"))
    assert isinstance(store, JsonFileMemoryStore)
    assert "falling back" in warning
