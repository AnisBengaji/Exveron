from __future__ import annotations

import re
from dataclasses import dataclass
from types import SimpleNamespace

from .findings import Finding, FindingsStore
from .identity import ensure_lowpriv_session
from .planner import _idor_obj
from .playbook import build_playbook, run_objective
from .validator import validate, _evidence

_JWT = re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
_REAL_ID = re.compile(r"/[A-Za-z][\w-]*/\d+(?:/|$)")


@dataclass
class Verdict:
    verified: bool
    method: str = "?"
    detail: str = ""


def _norm(v) -> Verdict:
    if isinstance(v, dict):
        return Verdict(bool(v.get("verified")), v.get("method", "?"),
                       v.get("detail") or v.get("reason", ""))
    if hasattr(v, "verified"):
        return Verdict(bool(v.verified), getattr(v, "method", "?"),
                       getattr(v, "detail", "") or getattr(v, "reason", ""))
    if isinstance(v, (tuple, list)):
        return Verdict(bool(v[0]), v[1] if len(v) > 1 else "?", v[2] if len(v) > 2 else "")
    return Verdict(bool(v))


def _derive_base(plan, target):
    for s in plan:
        for line in str(s.get("objective", "")).splitlines():
            if line.lower().startswith("target base url:"):
                return line.split(":", 1)[1].strip()
    return f"http://{target}:3000"


def run_assessment(target, scope, tools, llm, plan, store_path="findings.json",
                   base=None, graph=None, verbose=True,
                   pro=False, pro_select=None, pro_extra=None,
                   pro_approve=None, pro_allow_aggressive=False,
                   creds=None, login_url=None, deep=False, on_event=None):
    # on_event(dict) is an optional progress hook (e.g. for the web UI); default
    # None preserves the original behaviour exactly.
    def emit(**ev):
        if on_event:
            try:
                on_event(ev)
            except Exception:
                pass

    store = FindingsStore(store_path)
    base = base or _derive_base(plan, target)
    pb = build_playbook(tools, llm, scope, verbose=verbose, deep=deep)
    summary = []
    session = {"lp_token": None, "lp_uid": None, "lp_tried": False}
    emit(type="status", stage="exploit", message=f"testing {len(plan)} objective(s)", base=base)

    # persist the reasoned plan as hypotheses (coverage + cross-run memory)
    if graph is not None and getattr(graph, "ok", False):
        graph.add_tests(str(target), plan)

    def ensure_lowpriv():
        if not session["lp_tried"]:
            if creds:
                from .login import login_with_creds
                tok, uid, _role = login_with_creds(tools, base, creds, login_url, verbose)
                session["lp_token"], session["lp_uid"] = tok, uid
            else:
                session["lp_token"], session["lp_uid"] = ensure_lowpriv_session(base, verbose)
            session["lp_tried"] = True
        return session["lp_token"], session["lp_uid"]

    def process_step(step, pb_token, actor):
        vc = step["vuln_class"]
        emit(type="objective", state="start", vuln_class=vc, endpoint=step["endpoint"],
             severity=step.get("severity", "medium"), title=step.get("title", ""))
        log = run_objective(pb, step, base, pb_token, target, actor)
        log["objective"] = step["objective"].replace("{token}", pb_token or "")
        claimed = log.get("success", False)
        v = _norm(validate(log, llm, want_role=step.get("want_role", "admin"),
                           vuln_class=vc, actor_id=actor))
        emit(type="verdict", vuln_class=vc, endpoint=step["endpoint"],
             severity=step.get("severity", "medium"), title=step.get("title", ""),
             claimed=bool(claimed), verified=bool(v.verified),
             method=v.method, detail=v.detail)
        if v.verified:
            added = store.add(Finding(
                vuln_class=vc, target=str(target), endpoint=step["endpoint"],
                severity=step.get("severity", "medium"),
                title=step.get("title", step["objective"][:80]), objective=log["objective"],
                verified=True, method=v.method, detail=v.detail,
                evidence=_evidence(log)[:4000],
                steps=log.get("steps", len(log.get("events", []))),
            ))
            if graph:
                graph.add_finding(str(target), {
                    "vuln_class": vc, "severity": step.get("severity", "medium"),
                    "endpoint": step["endpoint"], "method": v.method,
                    "title": step.get("title", "")})
                # record the capability an auth bypass grants, for chaining
                if vc == "auth":
                    graph.add_capability(
                        str(target), "admin-token", detail=v.detail,
                        identity={"role": step.get("want_role", "admin"), "uid": ""},
                        from_finding=f"{vc}|{step['endpoint']}")
            emit(type="finding", vuln_class=vc, endpoint=step["endpoint"],
                 severity=step.get("severity", "medium"),
                 title=step.get("title", step["objective"][:80]),
                 method=v.method, detail=v.detail, stored=bool(added))
            if verbose:
                print(f"  -> VERIFIED ({v.method}); stored={added}")
        elif verbose:
            print(f"  -> not verified (playbook claimed={claimed})")
        if graph:
            graph.mark_test(str(target), vc, step["endpoint"], v.verified)
        summary.append((vc, step["endpoint"], claimed, v.verified))
        return v

    # ---- main pass: the planned objectives --------------------------------
    for step in plan:
        vc = step["vuln_class"]
        actor = None
        pb_token = None
        if vc in ("idor", "bola"):
            tok, uid = ensure_lowpriv()
            if not tok:
                if verbose:
                    print(f"\n=== {vc.upper()} :: {step['endpoint']} ===")
                    print("  (skipped: low-priv session unavailable)")
                summary.append((vc, step["endpoint"], None, False))
                continue
            pb_token, actor = tok, uid
        if verbose:
            print(f"\n=== {vc.upper()} :: {step['endpoint']} ===")
        process_step(step, pb_token, actor)

    # ---- chaining pass: post-auth IDOR sweep over the graph surface --------
    if graph is not None and getattr(graph, "ok", False):
        tok, uid = ensure_lowpriv()
        if tok:
            tested = {ep for (vc, ep, *_rest) in summary if vc == "idor"}
            extra = graph.endpoints(str(target), id_in_path=True)
            chained = [e for e in extra
                       if f"{e['method']} {e['path']}" not in tested
                       and _REAL_ID.search(e["path"])][:20]
            if chained and verbose:
                print(f"\n[chain] post-auth sweep: {len(chained)} more id-in-path "
                      f"endpoint(s) from the graph")
            for e in chained:
                label = f"{e['method']} {e['path']}"
                step = {"vuln_class": "idor", "severity": "high", "endpoint": label,
                        "title": f"IDOR on {e['path']} (chained)",
                        "objective": _idor_obj(base, SimpleNamespace(method=e["method"], path=e["path"]))}
                if verbose:
                    print(f"\n=== IDOR (chained) :: {label} ===")
                process_step(step, tok, uid)

    # ---- professional-tool pass (nuclei/dalfox/nikto/... via real binaries) --
    if pro:
        try:
            from .protools_integrate import run_pro_pass
            pro_summary, _notes = run_pro_pass(
                target, scope, base, store, graph=graph, select=pro_select,
                extra=pro_extra, approve=pro_approve,
                allow_aggressive=pro_allow_aggressive, verbose=verbose)
            summary.extend(pro_summary)
        except Exception as e:
            if verbose:
                print(f"\n[pro] professional-tool pass skipped: {e}")

    emit(type="complete", verified=len(store), tested=len(summary),
         summary=[{"vuln_class": vc, "endpoint": ep, "claimed": c, "verified": ok}
                  for vc, ep, c, ok in summary])
    if verbose:
        print(f"\n{'='*50}\nASSESSMENT COMPLETE — {len(store)} verified finding(s)")
        for vc, ep, c, ok in summary:
            tag = "VERIFIED" if ok else ("skipped " if c is None else "  --    ")
            print(f"  [{tag}] {vc:5} {ep}  (claimed={c})")
    return store, summary
