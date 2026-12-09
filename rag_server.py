#!/usr/bin/env python3
"""Exveron web backend — one chat box, two jobs.

FastAPI over the existing primitives. A single SSE endpoint (/api/message) routes
each message:
  * cybersecurity Q&A  -> RAG (hybrid + rerank) -> streamed, cited answer
  * "pentest <target>" -> scope-locked assessment, streamed live (recon -> plan ->
                          per-objective verdicts -> verified findings -> report)

Everything the agent CLI enforces is enforced here too: the target is scope-checked
before anything runs (webserver_intent.classify), and only exploit-verified findings
are reported. Backends initialise lazily so the UI still serves (and this module
still imports) when Ollama / the vector store aren't up yet.

Run:  uvicorn rag_server:app --host 0.0.0.0 --port 8000
Env:  CHAT_MODEL, EMBED_MODEL, EXVERON_STORE(local|chroma),
      EXVERON_CIDRS, EXVERON_HOSTS, REASON_MODEL, REPORT_DIR, OLLAMA_BASE
"""
from __future__ import annotations

import json
import os
import queue
import re
import threading

from fastapi import FastAPI, Request
from fastapi.responses import StreamingResponse
from fastapi.staticfiles import StaticFiles

from agent.scope import Scope
from webserver_intent import classify

# ---- config ---------------------------------------------------------------
MODEL = os.environ.get("CHAT_MODEL", "qwen3:4b")
EMBED = os.environ.get("EMBED_MODEL", "nomic-embed-text")
STORE_KIND = os.environ.get("EXVERON_STORE", "chroma")
REASON_MODEL = os.environ.get("REASON_MODEL")            # optional stronger planner
REPORT_DIR = os.environ.get("REPORT_DIR", ".")
CIDRS = [c.strip() for c in os.environ.get(
    "EXVERON_CIDRS", "172.30.0.0/24,127.0.0.1/32,::1/128").split(",") if c.strip()]
HOSTS = [h.strip() for h in os.environ.get(
    "EXVERON_HOSTS", "juice.acme.lab,localhost,127.0.0.1").split(",") if h.strip()]
MAX_STEPS = int(os.environ.get("EXVERON_MAX_STEPS", "16"))

CHAT_SYSTEM = (
    "You are Exveron, a red-team knowledge assistant for an authorized security lab. "
    "Answer using ONLY the numbered context passages provided. Cite the passages you "
    "rely on inline with bracketed numbers like [1] or [2]. Include concrete payloads, "
    "commands, or steps when they appear in the context. If the context does not contain "
    "the answer, say so plainly and do not invent details. Be precise and technical. /no_think"
)

# ---- lazy backends (so the UI serves even if a backend is down) -----------
_S: dict = {}


def get_scope() -> Scope:
    if "scope" not in _S:
        _S["scope"] = Scope(cidrs=CIDRS, hosts=HOSTS, budgets={"max_steps": MAX_STEPS})
    return _S["scope"]


def get_llm():
    if "llm" not in _S:
        from llm import LLM
        _S["llm"] = LLM(backend="ollama", model=MODEL)
    return _S["llm"]


def get_embedder():
    if "embedder" not in _S:
        from rag.embed import Embedder
        _S["embedder"] = Embedder(backend="ollama", model=EMBED)
    return _S["embedder"]


def get_store():
    """Open the vector store once; cache None on failure so chat degrades instead
    of raising on every request."""
    if "store" not in _S:
        try:
            from rag.store import open_store
            _S["store"] = open_store(STORE_KIND)
        except Exception as e:
            print(f"[server] vector store unavailable ({type(e).__name__}: {e}); "
                  "chat will report no knowledge base")
            _S["store"] = None
    return _S["store"]


def retrieve(query, k=6):
    store = get_store()
    if store is None:
        return []
    from rag.hybrid import hybrid_search
    from rag.rerank import llm_rerank
    cands = hybrid_search(store, get_embedder(), query, k=15)
    return llm_rerank(get_llm(), query, cands, k)


# ---- SSE helpers ----------------------------------------------------------
def sse(obj: dict) -> str:
    return "data: " + json.dumps(obj) + "\n\n"


def _slug(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "_", s or "target").strip("_") or "target"


app = FastAPI(title="Exveron")


# ---- chat (RAG) -----------------------------------------------------------
def _chat_stream(messages):
    query = messages[-1]["content"] if messages else ""
    try:
        hits = retrieve(query)
    except Exception as e:
        yield sse({"type": "error", "message": f"retrieval failed: {type(e).__name__}: {e}"})
        yield sse({"type": "done"})
        return
    if not hits:
        yield sse({"type": "token", "text": "I don't have a knowledge base loaded right now, "
                   "so I can't ground an answer. Start the vector store (and Ollama) and try again."})
        yield sse({"type": "done"})
        return
    context = "\n\n".join(f"[{i}] {h.text}" for i, h in enumerate(hits, 1))
    sources = [{"n": i, "citation": h.citation} for i, h in enumerate(hits, 1)]
    yield sse({"type": "sources", "sources": sources})
    prompt = [{"role": "system", "content": CHAT_SYSTEM}]
    prompt += messages[:-1][-6:]
    prompt.append({"role": "user", "content": f"Context passages:\n{context}\n\nQuestion: {query}"})
    try:
        for chunk in get_llm().complete_stream(prompt):
            if chunk:
                yield sse({"type": "token", "text": chunk})
    except Exception as e:
        yield sse({"type": "error", "message": f"{type(e).__name__}: {e}"})
    yield sse({"type": "done"})


# ---- pentest (scope-locked assessment) ------------------------------------
def _build_registry(scope):
    from agent.tools import (ToolRegistry, make_knowledge_tool, make_recon_tool,
                             make_http_tool, make_sqlmap_tool, make_nuclei_tool)
    reg = ToolRegistry(scope)
    reg.register(make_knowledge_tool(lambda q, k: [(h.citation, h.text) for h in retrieve(q, k)]))
    reg.register(make_recon_tool())
    reg.register(make_http_tool())
    reg.register(make_sqlmap_tool())
    reg.register(make_nuclei_tool())
    return reg


def _pentest_stream(intent):
    """Run the assessment in a worker thread; drain progress events to the client."""
    q: queue.Queue = queue.Queue()
    base = intent.base
    target = (base.split("://", 1)[-1])            # host[:port]
    opts = intent.options or {}

    def work():
        try:
            scope = get_scope()
            llm = get_llm()
            q.put({"type": "status", "stage": "recon", "message": f"mapping {base} …"})
            from agent.recon import recon
            surface = recon(target, scope, base=base, verbose=False)
            q.put({"type": "surface", "base": surface.base,
                   "endpoints": [{"method": e.method, "path": e.path, "status": e.status,
                                  "auth": e.is_auth, "id_in_path": e.id_in_path,
                                  "params": e.params} for e in surface.endpoints]})

            q.put({"type": "status", "stage": "plan", "message": "reasoning an attack plan …"})
            if REASON_MODEL:
                from agent.reason_planner import reason_plan
                plan = reason_plan(surface, get_llm(), max_steps=MAX_STEPS, verbose=False)
            else:
                from agent.planner import plan_from_surface
                plan = plan_from_surface(surface, max_steps=MAX_STEPS)
            if opts.get("only_classes"):
                keep = set(opts["only_classes"])
                plan = [s for s in plan if s["vuln_class"] in keep] or plan
            q.put({"type": "plan", "steps": [{"vuln_class": s["vuln_class"],
                   "endpoint": s["endpoint"], "severity": s.get("severity", "medium"),
                   "title": s.get("title", "")} for s in plan]})

            graph = None
            try:
                from agent.graph import SurfaceGraph
                graph = SurfaceGraph(verbose=False)
                if getattr(graph, "ok", False):
                    graph.add_surface(target, surface)
            except Exception:
                graph = None

            reg = _build_registry(scope)
            store_file = os.path.join(REPORT_DIR, f"findings_{_slug(base)}.json")
            from agent.orchestrator import run_assessment
            store, _summary = run_assessment(
                target, scope, reg, llm, plan, store_path=store_file, base=base,
                graph=graph, verbose=False, on_event=q.put,
                pro=bool(opts.get("pro")), pro_allow_aggressive=bool(opts.get("pro_aggressive")),
                creds=opts.get("creds"))
            if graph:
                try:
                    graph.close()
                except Exception:
                    pass

            from agent.report import render
            md = render([f.__dict__ for f in store.all()], target)
            out = os.path.join(REPORT_DIR, f"report_{_slug(base)}.md")
            try:
                with open(out, "w", encoding="utf-8") as fh:
                    fh.write(md)
            except Exception:
                out = None
            q.put({"type": "report", "markdown": md, "path": out})
        except Exception as e:
            q.put({"type": "error", "message": f"assessment failed: {type(e).__name__}: {e}"})
        finally:
            q.put({"type": "done"})

    threading.Thread(target=work, daemon=True).start()
    while True:
        ev = q.get()
        yield sse(ev)
        if ev.get("type") == "done":
            break


# ---- routes ---------------------------------------------------------------
@app.post("/api/message")
async def message(req: Request):
    body = await req.json()
    messages = body.get("messages", [])
    text = messages[-1]["content"] if messages else ""
    intent = classify(text, scope=get_scope())

    def gen():
        yield sse({"type": "intent", "mode": intent.mode, "target": intent.target,
                   "base": intent.base, "note": intent.note,
                   "options": intent.options})
        if intent.mode == "chat":
            yield from _chat_stream(messages)
        elif intent.mode == "pentest_needs_target":
            yield sse({"type": "token", "text": intent.note})
            yield sse({"type": "done"})
        elif intent.mode == "pentest" and not intent.scoped_ip:
            yield sse({"type": "refused", "message": intent.note})
            yield sse({"type": "token", "text": intent.note})
            yield sse({"type": "done"})
        else:
            yield from _pentest_stream(intent)

    return StreamingResponse(gen(), media_type="text/event-stream")


@app.post("/api/chat")
async def chat(req: Request):
    """Back-compat: pure RAG chat (no intent routing)."""
    body = await req.json()
    messages = body.get("messages", [])
    return StreamingResponse(_chat_stream(messages), media_type="text/event-stream")


@app.get("/api/config")
async def config():
    return {"scope": {"cidrs": CIDRS, "hosts": HOSTS}, "model": MODEL,
            "reason_model": REASON_MODEL, "store": STORE_KIND}


@app.get("/api/health")
async def health():
    return {"ok": True, "store_loaded": get_store() is not None}


app.mount("/", StaticFiles(directory="webapp", html=True), name="web")
