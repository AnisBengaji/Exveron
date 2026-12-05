"""Per-vuln-class playbooks as a LangGraph. Each class runs a deterministic
payload sequence through the existing tools; if none lands, a bounded LLM agent
step adapts. Returns a `log` dict compatible with the validator."""
from __future__ import annotations
import operator
import urllib.parse
from typing import Annotated, TypedDict

from langgraph.graph import START, END, StateGraph

from . import payloads as P
from .loop import run as agent_run

class PBState(TypedDict, total=False):
    vuln_class: str
    base: str
    path: str
    param: str
    fields: list
    token: str
    objective: str
    target: str
    events: Annotated[list, operator.add]
    steps: Annotated[int, operator.add]
    success: bool
    done: bool


def _parse_endpoint(ep):
    parts = ep.split(" ", 1)
    method = parts[0] if len(parts) > 1 else "GET"
    rest = parts[1] if len(parts) > 1 else parts[0]
    if "?" in rest:
        path, q = rest.split("?", 1)
        param = q.split("=", 1)[0] or None
    else:
        path, param = rest, None
    return method, path, param


def _mk(name, res):
    return {"kind": "tool", "name": name, "ok": res.ok,
            "output": (res.output or "")[:6000], "meta": res.meta}


def build_playbook(tools, llm, scope, verbose=True):
    def _fields(state):
        f = state.get("fields") or ["email", "password"]
        return (f[0], f[1] if len(f) > 1 else "password")

    def pb_auth(state):
        ef, pf = _fields(state)
        url = state["base"] + state["path"]
        evs = []
        for p in P.AUTH:
            res = tools.dispatch("http", {"url": url, "method": "POST",
                                          "data": {ef: p, pf: "Pass1234"}, "json": True})
            evs.append(_mk("http", res))
            if verbose: print(f"    [auth] payload {p!r} -> {'JWT!' if P.has_jwt(res.output) else 'no'}")
            if P.has_jwt(res.output):
                return {"events": evs, "steps": len(evs), "success": True, "done": True}
        return {"events": evs, "steps": len(evs)}
    def pb_sqli(state):
        url = state["base"] + state["path"]; param = state.get("param") or "q"
        res = tools.dispatch("sqlmap", {"url": f"{url}?{param}=", "param": param})
        evs = [_mk("sqlmap", res)]
        if res.meta and res.meta.get("injectable"):
            return {"events": evs, "steps": 1, "success": True, "done": True}
        for p in P.SQLI:
            qurl = f"{url}?{param}=" + urllib.parse.quote(p, safe="")
            res = tools.dispatch("http", {"url": qurl, "method": "GET"})
            evs.append(_mk("http", res))
            if verbose: print(f"    [sqli] payload {p!r} -> {'SQL error!' if P.has_sqlerror(res.output) else 'no'}")
            if P.has_sqlerror(res.output):
                return {"events": evs, "steps": len(evs), "success": True, "done": True}
        return {"events": evs, "steps": len(evs)}

    def pb_xss(state):
        url = state["base"] + state["path"]; param = state.get("param") or "q"
        evs = []
        for p in P.XSS:
            qurl = f"{url}?{param}=" + urllib.parse.quote(p, safe="")
            res = tools.dispatch("http", {"url": qurl, "method": "GET"})
            evs.append(_mk("http", res))
            if verbose: print(f"    [xss] payload {p!r} -> {'reflected!' if P.reflected(p, res.output) else 'no'}")
            if P.reflected(p, res.output):
                return {"events": evs, "steps": len(evs), "success": True, "done": True}
        return {"events": evs, "steps": len(evs)}

    def pb_idor(state):
        url = state["base"] + state["path"]; tok = state.get("token")
        res = tools.dispatch("http", {"url": url, "method": "GET",
                                      "headers": {"Authorization": f"Bearer {tok}"}})
        if verbose: print(f"    [idor] authed request -> HTTP in body (validator decides owner)")
        return {"events": [_mk("http", res)], "steps": 1, "done": True}

    def agent_fallback(state):
        if verbose: print("    [fallback] deterministic payloads missed; trying LLM agent")
        log = agent_run(state["objective"], state["target"], scope, tools, llm,
                        verbose=verbose, stuck_limit=2)
        return {"events": log.get("events", []), "steps": log.get("steps", 0),
                "success": bool(log.get("success")), "done": True}

    def route(state):
        return state["vuln_class"] if state["vuln_class"] in ("auth", "sqli", "xss", "idor") else "agent"

    def after_pb(state):
        return "end" if state.get("success") else "agent"

    g = StateGraph(PBState)
    g.add_node("auth", pb_auth); g.add_node("sqli", pb_sqli)
    g.add_node("xss", pb_xss); g.add_node("idor", pb_idor)
    g.add_node("agent", agent_fallback)
    g.add_conditional_edges(START, route,
        {"auth": "auth", "sqli": "sqli", "xss": "xss", "idor": "idor", "agent": "agent"})
    for n in ("auth", "sqli", "xss"):
        g.add_conditional_edges(n, after_pb, {"end": END, "agent": "agent"})
    g.add_edge("idor", END)
    g.add_edge("agent", END)
    return g.compile()


def run_objective(graph, step, base, token, target):
    _, path, param = _parse_endpoint(step["endpoint"])
    init = {"vuln_class": step["vuln_class"], "base": base, "path": path,
            "param": param or "q", "fields": step.get("fields", ["email", "password"]),
            "token": token, "objective": step["objective"], "target": target,
            "events": [], "steps": 0, "success": False, "done": False}
    out = graph.invoke(init)
    return {"objective": step["objective"], "target": target,
            "events": out.get("events", []), "success": bool(out.get("success")),
            "stop": "playbook", "steps": out.get("steps", 0)}
