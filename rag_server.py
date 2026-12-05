#!/usr/bin/env python3
"""Exveron — web chat for the red-team RAG. FastAPI backend over the existing
RAG primitives: retrieve (hybrid + rerank) -> stream a grounded, cited answer."""
import json
import os

from fastapi import FastAPI, Request
from fastapi.responses import StreamingResponse
from fastapi.staticfiles import StaticFiles

from llm import LLM
from rag.embed import Embedder
from rag.hybrid import hybrid_search
from rag.rerank import llm_rerank
from rag.store import open_store

MODEL = os.environ.get("CHAT_MODEL", "qwen3:4b")
EMBED = os.environ.get("EMBED_MODEL", "nomic-embed-text")

llm = LLM(backend="ollama", model=MODEL)
embedder = Embedder(backend="ollama", model=EMBED)
store = open_store("chroma")

SYSTEM = (
    "You are Exveron, a red-team knowledge assistant for an authorized security lab. "
    "Answer using ONLY the numbered context passages provided. Cite the passages you "
    "rely on inline with bracketed numbers like [1] or [2]. Include concrete payloads, "
    "commands, or steps when they appear in the context. If the context does not contain "
    "the answer, say so plainly and do not invent details. Be precise and technical. /no_think"
)

app = FastAPI()


def retrieve(query, k=6):
    cands = hybrid_search(store, embedder, query, k=15)
    return llm_rerank(llm, query, cands, k)


@app.post("/api/chat")
async def chat(req: Request):
    body = await req.json()
    messages = body.get("messages", [])
    query = messages[-1]["content"] if messages else ""

    def gen():
        try:
            hits = retrieve(query)
        except Exception as e:
            yield "data: " + json.dumps({"type": "error", "message": f"retrieval failed: {type(e).__name__}: {e}"}) + "\n\n"
            yield "data: " + json.dumps({"type": "done"}) + "\n\n"
            return
        context = "\n\n".join(f"[{i}] {h.text}" for i, h in enumerate(hits, 1))
        sources = [{"n": i, "citation": h.citation} for i, h in enumerate(hits, 1)]
        yield "data: " + json.dumps({"type": "sources", "sources": sources}) + "\n\n"

        prompt = [{"role": "system", "content": SYSTEM}]
        prompt += messages[:-1][-6:]
        prompt.append({"role": "user", "content": f"Context passages:\n{context}\n\nQuestion: {query}"})
        try:
            for chunk in llm.complete_stream(prompt):
                if chunk:
                    yield "data: " + json.dumps({"type": "token", "text": chunk}) + "\n\n"
        except Exception as e:
            yield "data: " + json.dumps({"type": "error", "message": f"{type(e).__name__}: {e}"}) + "\n\n"
        yield "data: " + json.dumps({"type": "done"}) + "\n\n"

    return StreamingResponse(gen(), media_type="text/event-stream")


app.mount("/", StaticFiles(directory="webapp", html=True), name="web")
