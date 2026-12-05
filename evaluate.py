#!/usr/bin/env python3
"""Retrieval evaluation harness. Reports Hit@1 / Hit@3 / Hit@6 / MRR so you can
PROVE where each retrieval component helps.

Two question sets:
  --set topical  broad conceptual queries (vector's home turf)
  --set exact    bare identifiers / literals: CVEs, flags, endpoints, functions
                 (where embeddings blur and BM25 should shine)

  python evaluate.py --set exact --method vector
  python evaluate.py --set exact --method hybrid
  python evaluate.py --set exact --method hybrid-rerank
Compare the three to see each component's contribution on the hard cases.
"""
import argparse
import json
from pathlib import Path

from llm import LLM
from rag.embed import Embedder
from rag.hybrid import hybrid_search
from rag.rerank import llm_rerank
from rag.store import open_store

TOPICAL = [
    {"q": "how do I test for SQL injection", "expect": ["sql-injection", "sql_injection"]},
    {"q": "XXE payload to read /etc/passwd", "expect": ["xxe", "xml"]},
    {"q": "exploit SSRF to reach cloud metadata", "expect": ["ssrf"]},
    {"q": "what is BOLA or IDOR", "expect": ["bola", "idor", "object-level", "authorization"]},
    {"q": "JWT none algorithm attack", "expect": ["jwt"]},
    {"q": "log4shell exploitation", "expect": ["log4shell", "log4", "jndi"]},
    {"q": "insecure deserialization in Java", "expect": ["deserialization"]},
    {"q": "server side template injection SSTI", "expect": ["ssti", "template"]},
    {"q": "open redirect vulnerability", "expect": ["redirect"]},
    {"q": "file upload bypass to get a shell", "expect": ["file-upload", "upload"]},
]

# Bare literals/identifiers — the case embeddings handle worst.
EXACT = [
    {"q": "CVE-2021-44228", "expect": ["log4", "jndi", "log4shell"]},
    {"q": "169.254.169.254", "expect": ["ssrf"]},
    {"q": "metadata.google.internal", "expect": ["ssrf"]},
    {"q": "xp_cmdshell", "expect": ["mssql", "sql"]},
    {"q": "ysoserial", "expect": ["deserialization"]},
    {"q": "sqlmap --os-shell", "expect": ["sql"]},
    {"q": "disallow-doctype-decl", "expect": ["xxe", "xml"]},
    {"q": "JSON_EXTRACT waf bypass", "expect": ["sql"]},
    {"q": "Metadata-Flavor header", "expect": ["ssrf"]},
    {"q": "jwt alg none", "expect": ["jwt"]},
]


def retrieve(method, store, embedder, llm, query, k, pool):
    if method == "vector":
        return store.query(embedder.embed([query], kind="query")[0], k=k)
    cands = hybrid_search(store, embedder, query, k=pool)
    if method == "hybrid":
        return cands[:k]
    return llm_rerank(llm, query, cands, k)         # hybrid-rerank


def first_match_rank(hits, expect) -> int:
    low = [e.lower() for e in expect]
    for i, h in enumerate(hits, 1):
        cit = h.citation.lower()
        if any(e in cit for e in low):
            return i
    return 0


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--set", default="exact", choices=["topical", "exact"])
    ap.add_argument("--method", default="hybrid-rerank",
                    choices=["vector", "hybrid", "hybrid-rerank"])
    ap.add_argument("--embedder", default="ollama")
    ap.add_argument("--embed-model", default="nomic-embed-text")
    ap.add_argument("--store", default="chroma", choices=["local", "chroma"])
    ap.add_argument("--index-path", default="rag_index.json")
    ap.add_argument("--backend", default="ollama")
    ap.add_argument("--model", default="qwen3:8b")
    ap.add_argument("-k", type=int, default=6)
    ap.add_argument("--pool", type=int, default=15)
    ap.add_argument("--questions", default=None, help="path to a JSON question set")
    args = ap.parse_args()

    if args.questions:
        questions = json.loads(Path(args.questions).read_text())
    else:
        questions = TOPICAL if args.set == "topical" else EXACT

    embedder = Embedder(backend=args.embedder, model=args.embed_model)
    store_kw = {"path": args.index_path} if args.store == "local" else {}
    store = open_store(args.store, **store_kw)
    llm = LLM(backend=args.backend, model=args.model)

    print(f"set={args.set}  method={args.method}  n={len(questions)}\n")
    h1 = h3 = h6 = 0
    rr = 0.0
    for item in questions:
        hits = retrieve(args.method, store, embedder, llm, item["q"], args.k, args.pool)
        rank = first_match_rank(hits, item["expect"])
        ok = rank > 0
        h1 += 1 if rank == 1 else 0
        h3 += 1 if 1 <= rank <= 3 else 0
        h6 += 1 if 1 <= rank <= 6 else 0
        rr += (1.0 / rank) if ok else 0.0
        print(f"  [{'Y' if ok else 'N'}] {('rank %d' % rank) if ok else 'MISS':7} | {item['q']}")

    n = len(questions)
    print(f"\n  Hit@1: {h1}/{n} = {h1/n:.2f}")
    print(f"  Hit@3: {h3}/{n} = {h3/n:.2f}")
    print(f"  Hit@6: {h6}/{n} = {h6/n:.2f}")
    print(f"  MRR:   {rr/n:.3f}")


if __name__ == "__main__":
    main()