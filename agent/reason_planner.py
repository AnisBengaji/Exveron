"""LLM-driven, hypothesis-first planner. Instead of emitting every vuln class on
every parameter (the rule-based planner), this shows the model the ACTUAL attack
surface and asks it to reason out which tests are worth running, where, and why —
so the plan adapts to whatever app the agent is pointed at.

Reliability for small models comes from structure, not free-form reasoning:
  * endpoints are referenced by index (the model never retypes a path),
  * vuln_class is constrained to the known set,
  * each item is validated against the real surface before it becomes a step,
  * if the model returns nothing usable, we fall back to the rule planner.

The objective TEXT and the step shape are reused from planner.py verbatim, so the
orchestrator / playbooks / validators downstream are completely unchanged.
"""
from __future__ import annotations

import json
import re

ALLOWED = ("auth", "idor", "bola", "sqli", "xss", "ci", "lfi", "ssti", "dataexp", "massassign")

# JSON schema forcing an ARRAY of test objects (qwen3 in json mode otherwise tends
# to emit a single object). Passed to Ollama's structured-output `format`.
_PLAN_SCHEMA = {
    "type": "array",
    "items": {
        "type": "object",
        "properties": {
            "ep": {"type": "integer"},
            "param": {"type": ["string", "null"]},
            "vuln_class": {"type": "string"},
            "priority": {"type": "integer"},
            "why": {"type": "string"},
        },
        "required": ["ep", "vuln_class", "priority"],
    },
}
_INJECTION = ("sqli", "xss", "ci", "lfi", "ssti")   # playbook executes these as GET query
_STATIC = (".js", ".css", ".png", ".jpg", ".jpeg", ".svg", ".ico", ".woff",
           ".woff2", ".ttf", ".map", ".gif", ".avif", ".webp", ".json")


def _candidates(surface):
    """Drop obvious static assets with nothing to test; keep everything else."""
    out = []
    for e in surface.endpoints:
        p = (e.path or "").lower()
        static = any(p.endswith(x) for x in _STATIC)
        if static and not getattr(e, "params", None) and not e.is_auth and not e.id_in_path:
            continue
        out.append(e)
    return out


def _serialize(cands):
    lines = []
    for i, e in enumerate(cands):
        flags = []
        if e.is_auth:
            flags.append("login")
        if e.id_in_path:
            flags.append("id-in-path")
        params = ",".join(e.params) if getattr(e, "params", None) else "-"
        lines.append(f"[{i}] {e.method} {e.path}  status={e.status} "
                     f"params={params} {' '.join(flags)}".rstrip())
    return "\n".join(lines)


_PROMPT = """You are a web application penetration-testing planner. Given the \
discovered attack surface of {base}, decide which security tests are worth \
running and prioritise them. Reason from each endpoint's PATH, PARAMETER NAMES, \
METHOD, STATUS and flags:
- a search/query/filter parameter suggests SQL injection and reflected XSS
- a numeric id in the path on a protected resource suggests IDOR
- a GET path with an object identifier like /users/{{username}} or /orders/{{id}} suggests \
broken object-level authorization (bola) — set param null
- a login endpoint suggests authentication bypass
- a parameter named like file/path/page/include/template/url suggests LFI or SSTI
- a parameter whose value could reach a shell/command suggests command injection
- an endpoint that lists users/records, or a /debug/_debug/export endpoint, suggests \
sensitive data exposure (dataexp) — set param null
- a create/register/update endpoint (POST/PUT) suggests mass assignment (massassign) \
— set param null
Skip static assets and endpoints with nothing to test. Do not test the same \
thing twice.{techline}

ATTACK SURFACE:
{table}

Allowed vuln_class values: auth, idor, bola, sqli, xss, ci, lfi, ssti, dataexp, massassign.
Return ONLY a JSON array (no prose), each item exactly:
{{"ep": <endpoint index int>, "param": <parameter name string or null>, \
"vuln_class": <one allowed value>, "priority": <1=highest..5=lowest int>, \
"why": "<short reason>"}}
Rules:
- "auth" only on a login endpoint; set param null.
- "idor" only where an id is in the path; set param null.
- "bola" only on a GET path containing an {{id}}/{{username}} placeholder; set param null.
- "dataexp" on a listing/debug endpoint; "massassign" on a create/update endpoint; set param null.
- "sqli","xss","ci","lfi","ssti" require a GET endpoint and a param that exists on it.
Give at most {max_steps} items, most promising first."""


def _parse_items(text):
    if not text:
        return []
    text = text.strip()
    text = re.sub(r"^```(?:json)?|```$", "", text, flags=re.MULTILINE).strip()
    # 1) a bare JSON array somewhere in the text
    i, j = text.find("["), text.rfind("]")
    if i != -1 and j != -1 and j > i:
        try:
            data = json.loads(text[i:j + 1])
            if isinstance(data, list):
                return [d for d in data if isinstance(d, dict)]
        except Exception:
            pass
    # 2) the model wrapped it in an object: {"plan":[...]}, {"tests":[...]}, etc.,
    #    or returned a single test object instead of an array
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            for v in obj.values():
                if isinstance(v, list) and v and isinstance(v[0], dict):
                    return [d for d in v if isinstance(d, dict)]
            if any(k in obj for k in ("ep", "vuln_class", "endpoint", "path")):
                return [obj]              # single test object -> one-item plan
    except Exception:
        pass
    return []


def _pick_fields(params):
    """Order login fields as [user_field, password_field] regardless of how the
    spec listed them (recon may give ['password','username'])."""
    params = list(params or [])
    pw = next((p for p in params if "pass" in (p or "").lower()), None)
    user = next((p for p in params if p != pw), None)
    return [user or "email", pw or "password"]


def _looks_login(e):
    return (getattr(e, "is_auth", False)
            or any(k in e.path.lower() for k in ("login", "signin", "session", "auth"))
            or any("pass" in (p or "").lower() for p in (e.params or [])))


def _resolve_ep(cands, ep):
    """Resolve an endpoint reference that the model gave either as an index or as
    a path/label string (reasoning models often echo the path instead of the index)."""
    try:
        return cands[int(ep)]
    except (ValueError, TypeError, IndexError):
        pass
    if isinstance(ep, str):
        s = ep.strip().split(" ", 1)[-1].split("?", 1)[0].rstrip("/")
        for e in cands:
            ep_path = e.path.rstrip("/")
            if ep_path == s or s.endswith(ep_path) or ep_path.endswith(s):
                return e
    return None


def _build(base, cands, items, max_steps, verbose):
    from agent.planner import (_SEV, _auth_obj, _sqli_obj, _xss_obj, _ci_obj,
                               _lfi_obj, _ssti_obj, _idor_obj)
    builders = {"sqli": _sqli_obj, "xss": _xss_obj, "ci": _ci_obj,
                "lfi": _lfi_obj, "ssti": _ssti_obj}
    plan, seen = [], set()
    for it in sorted(items, key=lambda d: d.get("priority", 3)):
        vc = str(it.get("vuln_class", "")).lower().strip()
        if vc not in ALLOWED:
            continue
        e = _resolve_ep(cands, it.get("ep", it.get("endpoint", it.get("path"))))
        if e is None:
            continue
        param = it.get("param")
        param = param.strip() if isinstance(param, str) and param.strip() else None

        if vc == "auth":
            if not _looks_login(e):
                continue
            obj = _auth_obj(base, e)
            label = f"{e.method} {e.path}"
            extra = {"want_role": "admin", "fields": _pick_fields(e.params)}
            title = f"Auth bypass on {e.path}"
        elif vc == "idor":
            if not e.id_in_path:
                continue
            obj = _idor_obj(base, e)
            label = f"{e.method} {e.path}"
            extra, title = {}, f"IDOR on {e.path}"
        elif vc == "bola":
            if "{" not in e.path or e.method != "GET":
                continue
            obj = (f"Target base URL: {base}\nTest {e.method} {base}{e.path} for broken "
                   "object-level authorization (BOLA): use your own token to read another "
                   "user's object by substituting their id into the path.")
            label = f"{e.method} {e.path}"
            extra, title = {}, f"BOLA on {e.path}"
        elif vc == "dataexp":
            obj = (f"Target base URL: {base}\nCheck whether {e.method} {base}{e.path} "
                   "exposes sensitive data (credentials / PII) of users in its response.")
            label = f"{e.method} {e.path}"
            extra, title = {}, f"Sensitive data exposure on {e.path}"
        elif vc == "massassign":
            obj = (f"Target base URL: {base}\nAttempt mass assignment on {e.method} "
                   f"{base}{e.path}: submit extra privileged fields (admin/role) and check "
                   "whether the created/updated object is granted them.")
            label = f"{e.method} {e.path}"
            extra, title = {}, f"Mass assignment on {e.path}"
        else:  # injection classes: need a real param (GET query or POST/PUT body)
            if param not in (e.params or []):
                param = e.params[0] if getattr(e, "params", None) else None
            if not param:
                continue
            obj = builders[vc](base, e, param)
            label = f"{e.method} {e.path}?{param}="
            extra, title = {}, f"{vc} in '{param}' on {e.path}"

        if (vc, label) in seen:
            continue
        seen.add((vc, label))
        step = {"vuln_class": vc, "severity": _SEV[vc], "endpoint": label,
                "title": title, "objective": obj,
                "rationale": str(it.get("why", ""))[:160], **extra}
        plan.append(step)
        if len(plan) >= max_steps:
            break
    if verbose:
        for s in plan:
            print(f"  - {s['vuln_class']:5} {s['endpoint']}  :: {s.get('rationale', '')}")
    return plan


def reason_plan(surface, llm, max_steps=16, verbose=True, tech=None):
    """Return an orchestrator-ready plan reasoned from the surface, or the
    rule-based plan if the model produces nothing usable."""
    cands = _candidates(surface)
    if not cands:
        return []
    techline = (f"\nDetected technologies: {', '.join(tech)}." if tech else "")
    prompt = _PROMPT.format(base=surface.base, techline=techline,
                            table=_serialize(cands), max_steps=max_steps)
    raw, items = "", []
    try:
        raw, _ = llm.complete_json([{"role": "user", "content": prompt}], _PLAN_SCHEMA)
        items = _parse_items(raw)
    except Exception as e:
        if verbose:
            print(f"[reason-planner] LLM error ({type(e).__name__}); falling back to rules")

    if items:
        plan = _build(surface.base, cands, items, max_steps, verbose)
        if plan:
            if verbose:
                print(f"[reason-planner] reasoned {len(plan)} objective(s) "
                      f"from {len(cands)} candidate endpoint(s)")
            return plan
        elif verbose:
            print(f"[reason-planner] parsed {len(items)} item(s) but none matched the "
                  f"surface (check vuln_class/ep/param)")
    if verbose:
        print("[reason-planner] no usable reasoned plan; using rule-based planner")
        if raw:
            print("[reason-planner] --- raw model output (first 1200 chars) ---")
            print(raw[:1200])
            print("[reason-planner] --- end raw output ---")
        else:
            print("[reason-planner] (model returned nothing — endpoint/timeout?)")
    from agent.planner import plan_from_surface
    return plan_from_surface(surface, max_steps=max_steps)

