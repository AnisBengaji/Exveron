#!/usr/bin/env python3
"""Export vectors + metadata as TSV for the TensorFlow Embedding Projector
(projector.tensorflow.org). Pure Python / Chroma — no SAC-blocked libs.
"""
import random

from rag.store import open_store

SAMPLE = 6000  # the projector is smooth up to ~10k points


def group(src):
    s = src or ""
    if s.startswith("document__"): return "WSTG"
    if s.startswith("src__"): return "HackTricks"
    if "sample_methodology" in s: return "sample"
    return "Payloads"


def clean(x):
    return (x or "").replace("\t", " ").replace("\n", " ").replace("\r", " ").strip()


store = open_store("chroma")
res = store.col.get(include=["embeddings", "metadatas", "documents"])
embs, metas, docs = res["embeddings"], res["metadatas"], res["documents"]
n = len(embs)
idx = list(range(n))
random.Random(0).shuffle(idx)
idx = idx[:SAMPLE]

with open("vectors.tsv", "w", encoding="utf-8") as fv, \
     open("metadata.tsv", "w", encoding="utf-8") as fm:
    fm.write("group\tsource\tcitation\ttext\n")             # multi-column -> header required
    for i in idx:
        v, m = embs[i], (metas[i] or {})
        fv.write("\t".join(f"{float(x):.5f}" for x in v) + "\n")   # vectors: NO header
        fm.write(f"{group(m.get('source',''))}\t{clean(m.get('source',''))}\t"
                 f"{clean(m.get('citation',''))}\t{clean(docs[i])[:160]}\n")

print(f"wrote vectors.tsv and metadata.tsv ({len(idx)} points)")