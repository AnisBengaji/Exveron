"""Offline RAG tests: chunk metadata + index→retrieve round-trip."""
import tempfile
from pathlib import Path

from llm import LLM
from rag.chunk import chunk_document
from rag.embed import Embedder
from rag.ingest import Document
from rag.pipeline import answer, build_index
from rag.store import LocalStore


def test_chunk_keeps_heading_and_overlaps():
    doc = Document(text="# Title\n\n" + ("word " * 400), source="x.md")
    chunks = chunk_document(doc, size=300, overlap=50)
    assert len(chunks) > 1
    assert chunks[0].heading == "Title"
    assert "x.md" in chunks[0].citation()


def test_index_and_retrieve_round_trip():
    with tempfile.TemporaryDirectory() as d:
        docs = Path(d) / "docs"; docs.mkdir()
        (docs / "a.md").write_text("# SQLi\nSQL injection concatenates input.\n")
        (docs / "b.md").write_text("# BOLA\nBOLA returns an object by id.\n")
        store = LocalStore(path=Path(d) / "idx.json")
        assert build_index(str(docs), store, Embedder("hash")) >= 2
        ans = answer("what is BOLA?", store, Embedder("hash"), LLM("stub"), k=2)
        assert ans.grounded and "b.md" in ans.hits[0].citation


def test_empty_index_is_not_grounded():
    with tempfile.TemporaryDirectory() as d:
        store = LocalStore(path=Path(d) / "idx.json")
        ans = answer("anything", store, Embedder("hash"), LLM("stub"), k=2)
        assert ans.grounded is False