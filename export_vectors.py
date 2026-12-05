#!/usr/bin/env python3
"""Export a sample of chunk vectors + metadata for a 2D corpus map.
Pure Python (Chroma only) — no scipy/sklearn, so Smart App Control won't block it.
"""
import json
import random

from rag.store import open_store

SAMPLE = 6000  # plenty for a 2D map; keeps the file ~30 MB

store = open_store("chroma")
res = store.col.get(include=["embeddings", "metadatas", "documents"])
embs, metas, docs = res["embeddings"], res["metadatas"], res["documents"]
n = len(embs)
print(f"collection has {n} chunks")

idx = list(range(n))
random.Random(0).shuffle(idx)
idx = idx[:SAMPLE]

out = []
for i in idx:
    m = metas[i] or {}
    out.append({
        "v": [round(float(x), 4) for x in embs[i]],      # the vector
        "source": m.get("source", ""),
        "citation": m.get("citation", ""),
        "text": (docs[i] or "")[:160],
    })

json.dump(out, open("corpus_vectors.json", "w"))
print(f"exported {len(out)} vectors -> corpus_vectors.json")