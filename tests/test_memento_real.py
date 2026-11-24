"""Runs the adapter against the REAL memento-memory VerbatimStore + SQLite (no network, no LLM).

Skipped when memento-memory is not installed. Uses a tiny deterministic embedder instead of
sentence-transformers so the test needs no model download.
"""
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import numpy as np
import pytest

pytest.importorskip("memento")
from memento.db import Database  # noqa: E402
from memento.verbatim_store import VerbatimStore  # noqa: E402

from techdebt_ai.memory.memento_store import MementoMemoryStore  # noqa: E402
from techdebt_ai.schemas import Assessment, Flag  # noqa: E402


class HashEmbedder:
    dimension = 384

    def embed(self, text):
        rng = np.random.default_rng(abs(hash(text)) % (2**32))
        v = rng.random(self.dimension).astype(np.float32)
        return v / np.linalg.norm(v)

    def embed_batch(self, texts):
        return [self.embed(t) for t in texts]


@pytest.fixture
def store(tmp_path):
    db = Database(tmp_path / "memento.db")
    client = SimpleNamespace(verbatim=VerbatimStore(db, HashEmbedder()))
    yield MementoMemoryStore(client=client)
    db.close()


def test_real_verbatim_roundtrip(store):
    t0 = datetime(2026, 8, 1, tzinfo=timezone.utc)
    store.save_assessment(Assessment(tech_key="log4j", name="log4j", version_in_use="2.14",
                                     flag=Flag.AMBER, flag_reason="old", assessed_at=t0))
    store.save_assessment(Assessment(tech_key="log4j", name="log4j", version_in_use="2.14",
                                     flag=Flag.RED, flag_reason="Log4Shell CVE-2021-44228 critical",
                                     assessed_at=t0 + timedelta(days=90)))
    store.save_assessment(Assessment(tech_key="react", name="react", flag=Flag.GREEN, assessed_at=t0))
    hist = store.get_history("log4j")
    assert [a.flag for a in hist] == [Flag.RED, Flag.AMBER]
    assert store.get_history("nothing") == []
    hits = store.search("Log4Shell")
    assert hits and hits[0].tech_key == "log4j"
