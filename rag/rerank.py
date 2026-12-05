"""LLM reranking: reorder candidate chunks by having the model judge relevance.

Hybrid search gives a good candidate pool fast, but embeddings/BM25 can't read
meaning the way the LLM can. We hand the model the query + numbered snippets and
ask which are actually most relevant, then reorder. Degrades gracefully: if the
model returns nothing usable, we keep the original order.
"""
from __future__ import annotations

import re

from rag.store import Hit


def llm_rerank(llm, query: str, hits: list[Hit], top_k: int,
               snippet_chars: int = 300) -> list[Hit]:
    if len(hits) <= top_k:
        return hits
    lines = []
    for i, h in enumerate(hits, 1):
        snippet = " ".join(h.text.split())[:snippet_chars]
        lines.append(f"[{i}] ({h.citation}) {snippet}")
    listing = "\n".join(lines)
    msgs = [
        {"role": "system", "content":
         "You are a search-result reranker. Given a query and numbered snippets, "
         "return the snippet numbers most relevant to the query, best first, as a "
         "comma-separated list. Output only numbers."},
        {"role": "user", "content":
         f"/no_think\nQuery: {query}\n\nSnippets:\n{listing}\n\n"
         f"Return the top {top_k} snippet numbers, best first, comma-separated:"},
    ]
    text, _ = llm.complete(msgs)
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL)
    nums = [int(n) for n in re.findall(r"\d+", text)]

    order: list[int] = []
    seen: set[int] = set()
    for n in nums:                       # the model's ranking, validated
        if 1 <= n <= len(hits) and n not in seen:
            seen.add(n)
            order.append(n)
    for n in range(1, len(hits) + 1):    # append anything it skipped (coverage)
        if n not in seen:
            order.append(n)
    return [hits[n - 1] for n in order[:top_k]]