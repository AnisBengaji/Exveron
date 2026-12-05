#!/usr/bin/env python3
"""RAG CLI: `index <folder>` then `ask "<question>"`."""
import argparse

from llm import LLM
from rag.embed import Embedder
from rag.pipeline import answer, build_index
from rag.store import open_store


def _common(ap):
    ap.add_argument("--embedder", default="hash",
                    choices=["hash", "ollama", "sentence-transformers"])
    ap.add_argument("--embed-model", default=None)
    ap.add_argument("--store", default="local", choices=["local", "chroma"])
    ap.add_argument("--index-path", default="rag_index.json")


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    pi = sub.add_parser("index")
    pi.add_argument("folder")
    pi.add_argument("--incremental", action="store_true",
                    help="only (re)embed changed files; delete removed ones")
    pi.add_argument("--seed-manifest", action="store_true",
                    help="record current file hashes without embedding")
    _common(pi)
    pa = sub.add_parser("ask")
    pa.add_argument("question")
    pa.add_argument("-k", type=int, default=6)
    pa.add_argument("--backend", default="stub",
                    choices=["stub", "anthropic", "ollama"])
    pa.add_argument("--model", default=None)
    _common(pa)
    args = ap.parse_args()

    if args.cmd == "index" and args.seed_manifest:
        from rag.incremental import seed_manifest
        print(f"seeded manifest from {seed_manifest(args.folder)} files (no embedding)")
        return

    embedder = Embedder(backend=args.embedder, model=args.embed_model)
    store_kw = {"path": args.index_path} if args.store == "local" else {}
    store = open_store(args.store, **store_kw)

    if args.cmd == "index":
        if args.incremental:
            from rag.incremental import incremental_index
            stats = incremental_index(args.folder, store, embedder)
            print(f"incremental index: {stats}")
        else:
            n = build_index(args.folder, store, embedder)
            print(f"indexed {n} chunks (embedder={embedder.name}, store={args.store})")
    else:
        ans = answer(args.question, store, embedder,
                     LLM(backend=args.backend, model=args.model), k=args.k)
        print(ans.render())


if __name__ == "__main__":
    main()