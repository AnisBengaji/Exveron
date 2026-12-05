"""Incremental indexing: only (re)embed files that changed, delete files that
were removed. Tracks a manifest of file -> content hash next to the index.

First time, seed the manifest from an index you already built (no embedding):
    seed_manifest(folder)                     # instant
Then on every change:
    incremental_index(folder, store, embedder)  # processes only the delta
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from rag.chunk import chunk_documents
from rag.ingest import SUPPORTED, load_file

MANIFEST = "index_manifest.json"


def _hash(b: bytes) -> str:
    return hashlib.md5(b).hexdigest()


def scan_folder(folder: str) -> dict:
    """relpath -> (abs Path, content hash) for every supported file."""
    out = {}
    base = Path(folder)
    for p in sorted(base.rglob("*")):
        if p.is_file() and p.suffix.lower() in SUPPORTED:
            rel = str(p.relative_to(base)).replace("\\", "/")
            out[rel] = (p, _hash(p.read_bytes()))
    return out


def seed_manifest(folder: str, manifest_path: str = MANIFEST) -> int:
    """Record current file hashes WITHOUT embedding — use right after a full
    build so later incremental runs have a baseline. Assumes the store already
    matches docs/."""
    current = scan_folder(folder)
    Path(manifest_path).write_text(json.dumps({r: h for r, (p, h) in current.items()}))
    return len(current)


def incremental_index(folder, store, embedder, manifest_path: str = MANIFEST,
                      **chunk_kw) -> dict:
    manifest = json.loads(Path(manifest_path).read_text()) if Path(manifest_path).exists() else {}
    current = scan_folder(folder)

    changed = [r for r, (p, h) in current.items() if manifest.get(r) != h]
    removed = [r for r in manifest if r not in current]

    for rel in removed:
        store.delete_source(Path(rel).name)

    added = 0
    for rel in changed:
        p, _h = current[rel]
        if rel in manifest:                 # changed (not new) -> drop old chunks
            store.delete_source(p.name)
        chunks = chunk_documents(load_file(p), **chunk_kw)
        if chunks:
            store.add(chunks, embedder.embed([c.text for c in chunks]), embedder.name)
            added += len(chunks)

    store.save()
    Path(manifest_path).write_text(json.dumps({r: h for r, (p, h) in current.items()}))
    return {"changed": len(changed), "removed": len(removed),
            "added_chunks": added, "total_files": len(current)}