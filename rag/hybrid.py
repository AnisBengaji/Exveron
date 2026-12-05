"""Hybrid retrieval: BM25 keyword search fused with vector search.

Vectors are great at meaning but blur exact tokens (CVE IDs, flags, function
names, error strings). BM25 nails those. We run both and fuse the rankings with
Reciprocal Rank Fusion (RRF), which needs no score normalization.

The BM25 index is built once per process from the store's chunks and cached.
"""
from __future__ import annotations

import math
import re
from collections import Counter

from rag.store import Hit

_TOK = re.compile(r"[a-zA-Z0-9_./-]+")


def _tok(s: str) -> list[str]:
    return [t.lower() for t in _TOK.findall(s)]


class BM25:
    def __init__(self, docs: list[tuple[str, str, dict]]):
        self.docs = docs                       # (text, citation, metadata)
        self.toks = [_tok(t) for t, _, _ in docs]
        self.N = len(docs)
        self.avgdl = (sum(len(t) for t in self.toks) / self.N) if self.N else 0.0
        df: Counter = Counter()
        for toks in self.toks:
            for w in set(toks):
                df[w] += 1
        self.idf = {w: math.log(1 + (self.N - d + 0.5) / (d + 0.5))
                    for w, d in df.items()}

    def search(self, query: str, k: int, k1: float = 1.5, b: float = 0.75) -> list[Hit]:
        q = _tok(query)
        scored: list[tuple[float, int]] = []
        for i, toks in enumerate(self.toks):
            if not toks:
                continue
            tf = Counter(toks)
            dl = len(toks)
            s = 0.0
            for w in q:
                f = tf.get(w, 0)
                if not f:
                    continue
                s += self.idf.get(w, 0.0) * (f * (k1 + 1)) / (
                    f + k1 * (1 - b + b * dl / self.avgdl))
            if s > 0:
                scored.append((s, i))
        scored.sort(reverse=True)
        out = []
        for s, i in scored[:k]:
            text, cit, meta = self.docs[i]
            out.append(Hit(text=text, citation=cit, score=round(s, 4), metadata=meta))
        return out


def _rrf(lists: list[list[Hit]], k: int, c: int = 60) -> list[Hit]:
    """Reciprocal Rank Fusion. Key hits by citation + text prefix so the same
    chunk from both lists is merged, not double-counted."""
    scores: dict = {}
    keep: dict = {}
    for hits in lists:
        for rank, h in enumerate(hits):
            key = (h.citation, h.text[:80])
            scores[key] = scores.get(key, 0.0) + 1.0 / (c + rank + 1)
            keep[key] = h
    fused = sorted(keep.values(),
                   key=lambda h: scores[(h.citation, h.text[:80])], reverse=True)
    return fused[:k]


_BM25_CACHE: dict = {}


def hybrid_search(store, embedder, query: str, k: int = 6, pool: int = 20) -> list[Hit]:
    """Fuse vector and keyword results. `pool` = how many each side contributes
    before fusion. `query` should already be the standalone/rewritten query."""
    vec = store.query(embedder.embed([query], kind="query")[0], k=pool)
    key = id(store)
    if key not in _BM25_CACHE:
        _BM25_CACHE[key] = BM25(store.all_records())
    kw = _BM25_CACHE[key].search(query, pool)
    return _rrf([vec, kw], k=k)