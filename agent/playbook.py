"""Per-vuln-class playbooks as a LangGraph. Escalation per objective:
  1. memory + static payloads (deterministic, reliable)
  2. reflect: LLM reads the failed responses, proposes new payloads, remembers wins
  3. agent fallback: bounded ReAct loop
Returns a `log` dict compatible with the validator."""
from __future__ import annotations
import json
import operator
import urllib.parse
from typing import Annotated, TypedDict

from langgraph.graph import START, END, StateGraph

from . import memory, payloads as P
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


def _dedup(xs):
    return list(dict.fromkeys(xs))
    
def _extract_payload(vc, args):
    data = args.get("data")
    url = args.get("url", "")
    if vc == "auth" and isinstance(data, dict):
        for k, v in data.items():
            if "mail" in k.lower() or k.lower() in ("email", "username", "user"):
                return v
    if vc in ("sqli", "xss"):
        if isinstance(data, dict):
            for v in data.values():
                if isinstance(v, str) and v:
                    return v
        if "?" in url:
            for kv in url.split("?", 1)[1].split("&"):
                if "=" in kv:
                    return urllib.parse.unquote(kv.split("=", 1)[1])
    return None


def _winning_payload(vc, log):
    """Find the payload in a fallback log whose tool result showed the success signal."""
    events = log.get("events", [])
    for i, e in enumerate(events):
        if e.get("kind") != "tool" or not e.get("ok"):
            continue
        out = e.get("output", "")
        hit = ((vc == "auth" and P.has_jwt(out)) or
               (vc == "sqli" and P.has_sqlerror(out)))
        if hit:
            for j in range(i - 1, -1, -1):
                if events[j].get("kind") == "llm":
                    return _extract_payload(vc, (events[j].get("parsed") or {}).get("args") or {})
    return None


def build_playbook(tools, llm, scope, verbose=True):
    def _fields(state):
        f = state.get("fields") or ["email", "password"]
        return (f[0], f[1] if len(f) > 1 else "password")

     def _try(vc, state, p):
        """Run one payload for a class; return (success_signal, event)."""
        url = state["base"] + state["path"]
        param = state.get("param") or "q"
        if vc == "auth":
            ef, pf = _fields(state)
            last = None
            for use_json in (True, False):      # some logins only inject via one encoding
                res = tools.dispatch("http", {"url": url, "method": "POST",
                                              "data": {ef: p, pf: "Pass1234"}, "json": use_json})
                last = _mk("http", res)
                if P.has_jwt(res.output):
                    return True, last
            return False, last
        if vc == "sqli":
            qurl = f"{url}?{param}=" + urllib.parse.quote(p, safe="")
            res = tools.dispatch("http", {"url": qurl, "method": "GET"})
            return P.has_sqlerror(res.output), _mk("http", res)
        if vc == "xss":
            qurl = f"{url}?{param}=" + urllib.parse.quote(p, safe="")
            res = tools.dispatch("http", {"url": qurl, "method": "GET"})
            return P.reflected(p, res.output), _mk("http", res)
        return False, None

    def _run_payloads(vc, state, candidates):
        evs = []
        for p in candidates:
            ok, ev = _try(vc, state, p)
            if ev:
                evs.append(ev)
            if verbose:
                print(f"    [{vc}] payload {p!r} -> {'HIT' if ok else 'no'}")
            if ok:
                memory.remember(vc, p)          # reinforce what worked
                return {"events": evs, "steps": len(evs), "success": True, "done": True}
        return {"events": evs, "steps": len(evs)}

    def pb_auth(state):
        return _run_payloads("auth", state, _dedup(memory.recall("auth") + P.AUTH))

    def pb_sqli(state):
        url = state["base"] + state["path"]; param = state.get("param") or "q"
        res = tools.dispatch("sqlmap", {"url": f"{url}?{param}=", "param": param})
        if res.meta and res.meta.get("injectable"):
            return {"events": [_mk("sqlmap", res)], "steps": 1, "success": True, "done": True}
        out = _run_payloads("sqli", state, _dedup(memory.recall("sqli") + P.SQLI))
        out["events"] = [_mk("sqlmap", res)] + out.get("events", [])
        out["steps"] = out.get("steps", 0) + 1
        return out

    def pb_xss(state):
        return _run_payloads("xss", state, _dedup(memory.recall("xss") + P.XSS))

    def pb_idor(state):
        url = state["base"] + state["path"]; tok = state.get("token")
        res = tools.dispatch("http", {"url": url, "method": "GET",
                                      "headers": {"Authorization": f"Bearer {tok}"}})
        if verbose: print("    [idor] authed request -> HTTP in body (validator decides owner)")
        return {"events": [_mk("http", res)], "steps": 1, "done": True}

    def reflect(state):
        """LLM reads the failed attempts and proposes new payloads; remember wins."""
        vc = state["vuln_class"]
        recent = [e.get("output", "")[:300] for e in state.get("events", [])
                  if e.get("kind") == "tool"][-3:]
        prompt = (
            f"You are testing for {vc} on {state['base']}{state['path']} "
            f"(parameter: {state.get('param')}). The payloads tried so far FAILED. "
            "From these response excerpts, infer why and propose up to 3 NEW payloads "
            f"likely to trigger {vc}. Responses:\n" + "\n---\n".join(recent) +
            '\n\nReply with ONLY JSON: {"payloads": ["...", "..."]}'
        )
        try:
            text, _ = llm.complete_json([{"role": "user", "content": prompt}])
            cands = [p for p in json.loads(text).get("payloads", []) if isinstance(p, str)][:3]
        except Exception:
            cands = []
        if verbose:
            print(f"    [reflect] {vc}: proposed {len(cands)} new payload(s)")
        evs = []
        for p in cands:
            ok, ev = _try(vc, state, p)
            if ev:
                evs.append(ev)
            if ok:
                memory.remember(vc, p)
                if verbose: print(f"    [reflect] NEW payload worked, remembered: {p!r}")
                return {"events": evs, "steps": len(evs), "success": True, "done": True}
        return {"events": evs, "steps": len(evs)}

    def agent_fallback(state):
        if verbose:
            print("    [fallback] reflection missed; trying full LLM agent")
        log = agent_run(state["objective"], state["target"], scope, tools, llm,
                        verbose=verbose, stuck_limit=2)
        if log.get("success"):
            p = _winning_payload(state["vuln_class"], log)
            if p:
                memory.remember(state["vuln_class"], p)
                if verbose:
                    print(f"    [fallback] learned payload, remembered: {p!r}")
        return {"events": log.get("events", []), "steps": log.get("steps", 0),
                "success": bool(log.get("success")), "done": True}

    def route(state):
        return state["vuln_class"] if state["vuln_class"] in ("auth", "sqli", "xss", "idor") else "agent"

    def after_pb(state):
        return "end" if state.get("success") else "reflect"

    def after_reflect(state):
        return "end" if state.get("success") else "agent"

    g = StateGraph(PBState)
    g.add_node("auth", pb_auth); g.add_node("sqli", pb_sqli)
    g.add_node("xss", pb_xss); g.add_node("idor", pb_idor)
    g.add_node("reflect", reflect); g.add_node("agent", agent_fallback)
    g.add_conditional_edges(START, route,
        {"auth": "auth", "sqli": "sqli", "xss": "xss", "idor": "idor", "agent": "agent"})
    for n in ("auth", "sqli", "xss"):
        g.add_conditional_edges(n, after_pb, {"end": END, "reflect": "reflect"})
    g.add_conditional_edges("reflect", after_reflect, {"end": END, "agent": "agent"})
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
