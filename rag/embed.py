"""Embedder — text to vector.
Backends: hash (offline, zero-dep), ollama (local, batched), sentence-transformers."""
from __future__ import annotations

import hashlib
import json
import math
import re
import urllib.request

_TOKEN = re.compile(r"[a-z0-9]+")


class Embedder:
    def __init__(self, backend: str = "hash", model: str | None = None,
                 dim: int = 256):
        self.backend = backend
        self.model = model
        self.dim = dim
        self._st = None

    @property
    def name(self) -> str:
        return f"{self.backend}:{self.model or ('dim%d' % self.dim)}"

    def embed(self, texts: list[str], kind: str = "document") -> list[list[float]]:
        """kind is 'document' (indexing) or 'query' (asking). Only nomic uses it."""
        if self.backend == "hash":
            return [self._hash(t) for t in texts]
        if self.backend == "ollama":
            return self._ollama(texts, kind)
        if self.backend == "sentence-transformers":
            return self._sentence_transformers(texts)
        raise ValueError(f"unknown embedder backend: {self.backend}")

    def _hash(self, text: str) -> list[float]:
        vec = [0.0] * self.dim
        for tok in _TOKEN.findall(text.lower()):
            h = int(hashlib.md5(tok.encode()).hexdigest(), 16)
            vec[h % self.dim] += 1.0
        norm = math.sqrt(sum(v * v for v in vec)) or 1.0
        return [v / norm for v in vec]

    def _ollama(self, texts: list[str], kind: str = "document") -> list[list[float]]:
        """Embed via local Ollama in batches, with progress. nomic-embed-text
        expects task prefixes, which sharply improves retrieval quality."""
        model = self.model or "nomic-embed-text"
        if "nomic" in model.lower():
            prefix = "search_query: " if kind == "query" else "search_document: "
            texts = [prefix + t for t in texts]
        out: list[list[float]] = []
        batch, total = 64, len(texts)
        for i in range(0, total, batch):
            payload = json.dumps({"model": model, "input": texts[i:i + batch]}).encode()
            req = urllib.request.Request(
                "http://192.168.233.1:11434/api/embed", data=payload,
                headers={"Content-Type": "application/json"})
            try:
                with urllib.request.urlopen(req, timeout=300) as r:
                    out.extend(json.loads(r.read())["embeddings"])
            except Exception as e:
                raise RuntimeError(
                    f"Ollama embedding failed ({model}): {e}. "
                    f"Is Ollama running and `ollama pull {model}` done?") from e
            if total > 1:
                print(f"  embedded {min(i + batch, total)}/{total} chunks", flush=True)
        return out

    def _sentence_transformers(self, texts: list[str]) -> list[list[float]]:
        if self._st is None:
            from sentence_transformers import SentenceTransformer
            self._st = SentenceTransformer(self.model or "all-MiniLM-L6-v2")
        return [v.tolist() for v in self._st.encode(texts, normalize_embeddings=True)]