from __future__ import annotations

import re
from dataclasses import dataclass

from .findings import Finding, FindingsStore
from .identity import ensure_lowpriv_session
from .playbook import build_playbook, run_objective
from .validator import validate, _evidence

_JWT = re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")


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
                   base=None, graph=None, verbose=True):
    store = FindingsStore(store_path)
    base = base or _derive_base(plan, target)
    pb = build_playbook(tools, llm, scope, verbose=verbose)
    lp_token = lp_uid = None
    lp_tried = False
    summary = []

    for step in plan:
        vc = step["vuln_class"]
        actor = None
        pb_token = None

        if vc == "idor":
            if not lp_tried:
                lp_token, lp_uid = ensure_lowpriv_session(base, verbose)
                lp_tried = True
            if not lp_token:
                if verbose:
                    print(f"\n=== {vc.upper()} :: {step['endpoint']} ===")
                    print("  (skipped: low-priv session unavailable)")
                summary.append((vc, step["endpoint"], None, False))
                continue
            pb_token, actor = lp_token, lp_uid

        if verbose:
            print(f"\n=== {vc.upper()} :: {step['endpoint']} ===")
        log = run_objective(pb, step, base, pb_token, target)
        log["objective"] = step["objective"].replace("{token}", pb_token or "")
        claimed = log.get("success", False)
        v = _norm(validate(log, llm, want_role=step.get("want_role", "admin"),
                           vuln_class=vc, actor_id=actor))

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
            if verbose:
                print(f"  -> VERIFIED ({v.method}); stored={added}")
        elif verbose:
            print(f"  -> not verified (playbook claimed={claimed})")
        summary.append((vc, step["endpoint"], claimed, v.verified))

    if verbose:
        print(f"\n{'='*50}\nASSESSMENT COMPLETE — {len(store)} verified finding(s)")
        for vc, ep, c, ok in summary:
            tag = "VERIFIED" if ok else ("skipped " if c is None else "  --    ")
            print(f"  [{tag}] {vc:5} {ep}  (claimed={c})")
    return store, summary
