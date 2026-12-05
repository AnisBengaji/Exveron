"""Vector store — hold chunks + vectors, retrieve closest to a query.
Backends: local (JSON, zero-dep) and chroma (opt-in)."""
from __future__ import annotations

import json
import math
from dataclasses import asdict, dataclass
from pathlib import Path

from rag.chunk import Chunk


@dataclass
class Hit:
    text: str
    citation: str
    score: float
    metadata: dict


class LocalStore:
    def __init__(self, path: str | Path = "rag_index.json"):
        self.path = Path(path)
        self.records: list[dict] = []
        self.embedder_name: str | None = None
        if self.path.exists():
            data = json.loads(self.path.read_text())
            self.records = data["records"]
            self.embedder_name = data.get("embedder")

    def add(self, chunks, vectors, embedder_name: str) -> None:
        self.embedder_name = embedder_name
        for ch, vec in zip(chunks, vectors):
            rec = asdict(ch)
            rec["citation"] = ch.citation()
            rec["vector"] = vec
            self.records.append(rec)

    def save(self) -> Path:
        self.path.write_text(json.dumps(
            {"embedder": self.embedder_name, "records": self.records}))
        return self.path

    def query(self, qvec: list[float], k: int = 4) -> list[Hit]:
        scored = [(_cosine(qvec, r["vector"]), r) for r in self.records]
        scored.sort(key=lambda s: s[0], reverse=True)
        return [Hit(text=r["text"], citation=r["citation"], score=round(s, 4),
                    metadata={"source": r["source"], "page": r["page"],
                              "heading": r["heading"], "index": r["index"]})
                for s, r in scored[:k]]

    def delete_source(self, source: str) -> None:
        self.records = [r for r in self.records if r["source"] != source]

    def all_records(self) -> list[tuple[str, str, dict]]:
        """(text, citation, metadata) for every chunk — used by keyword search."""
        return [(r["text"], r["citation"],
                 {"source": r["source"], "page": r["page"],
                  "heading": r["heading"], "index": r["index"]})
                for r in self.records]

    def __len__(self) -> int:
        return len(self.records)


def _cosine(a, b) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a)) or 1.0
    nb = math.sqrt(sum(y * y for y in b)) or 1.0
    return dot / (na * nb)


class ChromaStore:
    def __init__(self, path: str = "chroma_db", collection: str = "redteam_kb"):
        import chromadb
        self.client = chromadb.PersistentClient(path=path)
        self.col = self.client.get_or_create_collection(collection)

    def add(self, chunks, vectors, embedder_name: str) -> None:
        B = 5000  # stay under Chroma's max write batch (5461)
        ids = [f"{c.source}:{c.page}:{c.index}" for c in chunks]
        docs = [c.text for c in chunks]
        metas = [{k: v for k, v in {
                    "citation": c.citation(), "source": c.source,
                    "page": c.page, "heading": c.heading}.items()
                  if v is not None} for c in chunks]
        for i in range(0, len(ids), B):
            self.col.upsert(ids=ids[i:i + B], embeddings=vectors[i:i + B],
                            documents=docs[i:i + B], metadatas=metas[i:i + B])

    def save(self):
        return None

    def query(self, qvec, k: int = 4) -> list[Hit]:
        res = self.col.query(query_embeddings=[qvec], n_results=k)
        return [Hit(text=t, citation=m.get("citation", m["source"]),
                    score=round(1 - d, 4), metadata=m)
                for t, m, d in zip(res["documents"][0], res["metadatas"][0],
                                   res["distances"][0])]

    def delete_source(self, source: str) -> None:
        self.col.delete(where={"source": source})

    def all_records(self) -> list[tuple[str, str, dict]]:
        res = self.col.get(include=["documents", "metadatas"])
        out = []
        for t, m in zip(res["documents"], res["metadatas"]):
            out.append((t, m.get("citation", m.get("source", "?")), m))
        return out


def open_store(backend: str = "local", **kw):
    if backend == "local":
        return LocalStore(**kw)
    if backend == "chroma":
        return ChromaStore(**kw)
    raise ValueError(f"unknown store backend: {backend}")