"""Per-vuln-class playbooks as a LangGraph. auth/sqli/xss escalate
(memory+static payloads -> reflect -> agent fallback); ci/lfi/ssti/idor are
deterministic-only. Payloads are reused from memory and new wins are remembered.
Returns a `log` dict compatible with the validator."""
from __future__ import annotations
import json
import operator
import urllib.parse
from typing import Annotated, TypedDict

from langgraph.graph import START, END, StateGraph

from . import memory, payloads as P
from .loop import run as agent_run

ESCALATE = ("auth", "sqli", "xss")
DETERMINISTIC = ("idor", "ci", "lfi", "ssti", "dataexp", "massassign")


class PBState(TypedDict, total=False):
    vuln_class: str
    base: str
    path: str
    param: str
    method: str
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


def _html_reflected(payload, out):
    """A payload counts as reflected-XSS only in an HTML response. Echoing it in a
    JSON body (what APIs do) is not executable, so it must not be treated as a hit."""
    low = (out or "").lower()
    if not ("<html" in low or "<!doctype" in low or "<body" in low or "text/html" in low):
        return False
    return payload in (out or "")


def _extract_payload(vc, args):
    data = args.get("data")
    url = args.get("url", "")
    if vc == "auth" and isinstance(data, dict):
        for k, v in data.items():
            if "mail" in k.lower() or k.lower() in ("email", "username", "user"):
                return v
    if vc in ("sqli", "xss", "ci", "lfi", "ssti"):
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


def build_playbook(tools, llm, scope, verbose=True, deep=False):
    def _fields(state):
        f = state.get("fields") or ["email", "password"]
        return (f[0], f[1] if len(f) > 1 else "password")

    def _get_with(state, p):
        param = state.get("param") or "q"
        url = state["base"] + state["path"]
        qurl = f"{url}?{param}=" + urllib.parse.quote(p, safe="")
        return tools.dispatch("http", {"url": qurl, "method": "GET"})

    def _send_payload(state, p):
        """Deliver one payload into the parameter under test — as a GET query arg,
        or as a POST/PUT JSON body field, per the endpoint's own method. Lets
        injection classes test API endpoints, not just GET query params."""
        method = (state.get("method") or "GET").upper()
        if method == "GET":
            return _get_with(state, p)
        param = state.get("param") or "q"
        url = state["base"] + state["path"]
        return tools.dispatch("http", {"url": url, "method": method,
                                       "data": {param: p}, "json": True})

    def _try(vc, state, p):
        """Run one payload for a class; return (success_signal, event)."""
        url = state["base"] + state["path"]
        if vc == "auth":
            ef, pf = _fields(state)
            last = None
            for use_json in (True, False):
                res = tools.dispatch("http", {"url": url, "method": "POST",
                                              "data": {ef: p, pf: "Pass1234"}, "json": use_json})
                last = _mk("http", res)
                if P.has_jwt(res.output):
                    return True, last
            return False, last
        if vc == "sqli":
            res = _send_payload(state, p)
            return P.has_sqlerror(res.output), _mk("http", res)
        if vc == "xss":
            res = _send_payload(state, p)
            return _html_reflected(p, res.output), _mk("http", res)
        if vc == "ci":
            res = _send_payload(state, p)
            return P.cmd_exec(res.output), _mk("http", res)
        if vc == "lfi":
            res = _send_payload(state, p)
            return P.lfi_read(res.output), _mk("http", res)
        if vc == "ssti":
            res = _send_payload(state, p)
            return P.ssti_eval(p, res.output), _mk("http", res)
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
                memory.remember(vc, p)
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
        cands = _dedup(memory.recall("xss") + P.XSS)
        evs = []
        # 1. server-side reflection (HTTP)
        for p in cands:
            ok, ev = _try("xss", state, p)
            if ev:
                evs.append(ev)
            if verbose:
                print(f"    [xss] payload {p!r} -> {'HIT' if ok else 'no'}")
            if ok:
                memory.remember("xss", p)
                return {"events": evs, "steps": len(evs), "success": True, "done": True}
        # 2. client-side / DOM execution (headless browser), tested against the
        #    ENDPOINT UNDER TEST (direct + SPA hash-route mirrors of this path)
        from .browser import browser_available, verify_xss_endpoint
        if not browser_available():
            if verbose:
                print("    [xss/browser] playwright not installed; skipping browser check")
            return {"events": evs, "steps": len(evs)}
        base = state["base"]
        path = state["path"]
        param = state.get("param") or "q"
        for p in cands:
            fired, fired_url, detail = verify_xss_endpoint(base, path, param, p)
            evs.append({"kind": "tool", "name": "browser", "ok": True,
                        "output": (f"BROWSER-XSS-FIRED at {fired_url}\npayload={p}"
                                   if fired else
                                   f"browser: no execution for {p!r} on {path} ({detail})"),
                        "meta": {"fired": fired, "url": fired_url}})
            if verbose:
                print(f"    [xss/browser] payload {p!r} on {path} -> "
                      f"{'FIRED @ ' + fired_url if fired else 'no'}")
            if fired:
                memory.remember("xss", p)
                return {"events": evs, "steps": len(evs), "success": True, "done": True}
        return {"events": evs, "steps": len(evs)}

    def pb_ci(state):
        return _run_payloads("ci", state, _dedup(memory.recall("ci") + P.CMD))

    def pb_lfi(state):
        return _run_payloads("lfi", state, _dedup(memory.recall("lfi") + P.LFI))

    def pb_ssti(state):
        return _run_payloads("ssti", state, _dedup(memory.recall("ssti") + P.SSTI))

    def pb_dataexp(state):
        url = state["base"] + state["path"]
        res = tools.dispatch("http", {"url": url, "method": state.get("method", "GET")})
        if verbose:
            print("    [dataexp] GET -> validator scans response for credential/PII fields")
        return {"events": [_mk("http", res)], "steps": 1, "done": True}

    def pb_massassign(state):
        import time
        uname = "exv_ma_%d" % (int(time.time()) % 1000000)
        base = state["base"]
        url = base + state["path"]
        body = dict({"username": uname, "user": uname, "email": uname + "@lab.local",
                     "password": "Passw0rd!123"}, **P.MASS_FIELDS)
        evs = [{"kind": "tool", "name": "massassign", "ok": True,
                "output": f"MASSASSIGN-USER={uname}", "meta": {}}]
        r1 = tools.dispatch("http", {"url": url, "method": state.get("method", "POST"),
                                     "data": body, "json": True})
        evs.append(_mk("http", r1))   # the register response itself may echo the object
        # Re-read our new account to see if the privileged field stuck. Derive the
        # candidate locations generically from the create path (no app-specific
        # endpoints): the collection it belongs to, that collection's common
        # debug/listing convention, and the per-user resource.
        path = state["path"]
        low = path.lower()
        coll = path
        for verb in ("/register", "/signup", "/sign-up", "/create", "/new", "/add"):
            if low.endswith(verb):
                coll = path[:-len(verb)]
                break
        parent = path.rsplit("/", 1)[0] or ""
        probes, seen = [], set()
        for c in (coll, parent):
            c = (c or "").rstrip("/")
            for pr in (c or "/", c + "/_debug", c + "/debug", c + "/" + uname):
                if pr and pr not in seen:
                    seen.add(pr)
                    probes.append(pr)
        for probe in probes:
            rp = tools.dispatch("http", {"url": base + probe, "method": "GET"})
            evs.append(_mk("http", rp))
        if verbose:
            print(f"    [massassign] registered {uname} with privileged fields; "
                  "validator checks if it was granted")
        return {"events": evs, "steps": len(evs), "done": True}

    def pb_idor(state):
        url = state["base"] + state["path"]; tok = state.get("token")
        res = tools.dispatch("http", {"url": url, "method": "GET",
                                      "headers": {"Authorization": f"Bearer {tok}"}})
        if verbose:
            print("    [idor] authed request -> HTTP in body (validator decides owner)")
        return {"events": [_mk("http", res)], "steps": 1, "done": True}

    def reflect(state):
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
                if verbose:
                    print(f"    [reflect] NEW payload worked, remembered: {p!r}")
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
        vc = state["vuln_class"]
        return vc if vc in ESCALATE + DETERMINISTIC else "agent"

    def after_pb(state):
        return "end" if state.get("success") else "reflect"

    def after_reflect(state):
        if state.get("success"):
            return "end"
        # the full LLM agent fallback is slow and, on a small model, unreliable —
        # only run it when deep mode is explicitly requested.
        return "agent" if deep else "end"

    g = StateGraph(PBState)
    g.add_node("auth", pb_auth)
    g.add_node("sqli", pb_sqli)
    g.add_node("xss", pb_xss)
    g.add_node("ci", pb_ci)
    g.add_node("lfi", pb_lfi)
    g.add_node("ssti", pb_ssti)
    g.add_node("idor", pb_idor)
    g.add_node("dataexp", pb_dataexp)
    g.add_node("massassign", pb_massassign)
    g.add_node("reflect", reflect)
    g.add_node("agent", agent_fallback)

    g.add_conditional_edges(START, route, {
        "auth": "auth", "sqli": "sqli", "xss": "xss",
        "ci": "ci", "lfi": "lfi", "ssti": "ssti", "idor": "idor",
        "dataexp": "dataexp", "massassign": "massassign", "agent": "agent",
    })
    for n in ESCALATE:
        g.add_conditional_edges(n, after_pb, {"end": END, "reflect": "reflect"})
    g.add_conditional_edges("reflect", after_reflect, {"end": END, "agent": "agent"})
    for n in ("ci", "lfi", "ssti", "idor", "dataexp", "massassign", "agent"):
        g.add_edge(n, END)
    return g.compile()


def run_objective(graph, step, base, token, target):
    method, path, param = _parse_endpoint(step["endpoint"])
    init = {"vuln_class": step["vuln_class"], "base": base, "path": path,
            "param": param or "q", "method": method,
            "fields": step.get("fields", ["email", "password"]),
            "token": token, "objective": step["objective"], "target": target,
            "events": [], "steps": 0, "success": False, "done": False}
    out = graph.invoke(init)
    return {"objective": step["objective"], "target": target,
            "events": out.get("events", []), "success": bool(out.get("success")),
            "stop": "playbook", "steps": out.get("steps", 0)}

