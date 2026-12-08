"""Independent verification — 'no exploit, no report'. Class-aware and
deterministic wherever possible; the LLM judge is only a strict backstop."""
from __future__ import annotations

import base64
import json
import re

_JWT = re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
_SQLERR = re.compile(
    r"(SQLITE_ERROR|incomplete input|unrecognized token|SQL syntax|SQLSTATE|"
    r"ORA-\d{4}|you have an error in your sql|sqlite3\.\w+Error|"
    r'near "[^"]*": syntax error)', re.I)
_CMD_RE = re.compile(r"uid=\d+\([^)]+\)\s+gid=\d+")    # output of `id`
_LFI_RE = re.compile(r"root:.*?:0:0:")                 # /etc/passwd signature
_SSTI_RESULT = "41890969"                             # 1337 * 31337
_OWNER_KEYS = ("UserId", "userId", "ownerId", "user_id", "owner")


def _ok(method, reason):
    return {"verified": True, "method": method, "reason": reason}


def _no(method, reason):
    return {"verified": False, "method": method, "reason": reason}


def _evidence(log):
    return "\n".join(e.get("output", "") for e in log.get("events", [])
                     if e.get("kind") == "tool" and e.get("ok"))


def _decode_jwt(tok):
    try:
        payload = tok.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload))
    except Exception:
        return None


def _role_of(payload):
    if not isinstance(payload, dict):
        return None
    if "role" in payload:
        return payload["role"]
    data = payload.get("data")
    if isinstance(data, dict):
        return data.get("role")
    return None


def _server_responded(log):
    for e in log.get("events", []):
        if e.get("kind") == "tool" and e.get("ok") and "HTTP " in (e.get("output") or ""):
            return True
    return False


def _sqlmap_confirmed(ev):
    low = ev.lower()
    return "injection point" in low or ("parameter:" in low and "payload:" in low)


def _xss_reflected(ev):
    # reflection only counts as XSS in an HTML response — echoing a payload inside a
    # JSON body (as APIs do) is not executable and must NOT verify. Non-HTML XSS is
    # only confirmed by real browser execution (BROWSER-XSS-FIRED), checked above.
    low = ev.lower()
    if not ("<html" in low or "<!doctype" in low or "<body" in low or "text/html" in low):
        return False
    return ("<script>alert(1)</script>" in ev) or ("<iframe src=javascript" in ev)


def _find_owner(obj):
    if isinstance(obj, dict):
        for k in _OWNER_KEYS:
            if k in obj:
                return obj[k]
        for v in obj.values():
            r = _find_owner(v)
            if r is not None:
                return r
    elif isinstance(obj, list):
        for v in obj:
            r = _find_owner(v)
            if r is not None:
                return r
    return None


def _idor_hit(log, actor_id):
    if actor_id is None:
        return None
    for e in log.get("events", []):
        if e.get("kind") != "tool" or not e.get("ok"):
            continue
        out = e.get("output", "")
        if "HTTP 200" not in out or "\n" not in out:
            continue
        try:
            owner = _find_owner(json.loads(out.split("\n", 1)[1]))
        except Exception:
            continue
        if owner is not None and str(owner) != str(actor_id):
            return f"accessed resource owned by user {owner} as user {actor_id} (HTTP 200)"
    return None


_SENS_RE = re.compile(
    r'"(?:password|passwd|pwd|pass_hash|password_hash|hash|ssn|creditcard|'
    r'credit_card|card_number|cvv)"\s*:\s*"?[^",}\s]', re.I)


def _is_privileged(obj):
    if not isinstance(obj, dict):
        return False
    for k in ("admin", "isAdmin", "is_admin", "is_staff"):
        if obj.get(k) in (True, 1, "true", "True", "1"):
            return True
    return str(obj.get("role", "")).lower() in ("admin", "administrator")


def _find_user(obj, uname):
    if isinstance(obj, dict):
        if uname and str(obj.get("username") or obj.get("user") or "") == uname:
            return obj
        for v in obj.values():
            r = _find_user(v, uname)
            if r is not None:
                return r
    elif isinstance(obj, list):
        for v in obj:
            r = _find_user(v, uname)
            if r is not None:
                return r
    return None


def _massassign_hit(log, uname):
    """True only if the user WE created shows a privileged attribute — ties the
    proof to our injected account so a pre-existing admin can't false-positive."""
    if not uname:
        return None
    for e in log.get("events", []):
        if e.get("kind") != "tool" or not e.get("ok"):
            continue
        out = e.get("output", "")
        body = out.split("\n", 1)[1] if "\n" in out else out
        try:
            data = json.loads(body)
        except Exception:
            continue
        obj = _find_user(data, uname)
        if obj is not None and _is_privileged(obj):
            return f"account '{uname}' we created holds a privileged attribute (admin/role) via mass assignment"
    return None


def _next_http(events, i):
    """The next real HTTP response after index i (skipping bola marker events)."""
    for e in events[i + 1:]:
        if e.get("kind") == "tool" and e.get("name") != "bola" and "HTTP " in (e.get("output") or ""):
            return e.get("output", "")
    return ""


def _bola_hit(log):
    """Confirmed only if we read another user's object WITH our token AND the same
    object is denied anonymously (proving it's access-controlled, not just public)."""
    ev = _evidence(log)
    m = re.search(r"victim=(\S+)", ev)
    victim = m.group(1) if m else None
    events = log.get("events", [])
    authed_hit = anon_denied = anon_open = False
    for idx, e in enumerate(events):
        out = e.get("output", "")
        if "authed-request" in out:
            resp = _next_http(events, idx)
            if "HTTP 200" in resp and victim and victim in resp:
                authed_hit = True
        elif "anon-request" in out:
            resp = _next_http(events, idx)
            if "HTTP 401" in resp or "HTTP 403" in resp:
                anon_denied = True
            elif "HTTP 200" in resp:
                anon_open = True
    if authed_hit and anon_denied:
        return _ok("bola-crossaccess",
                   f"accessed another user ({victim})'s object with our token; anonymous access is denied")
    if authed_hit and anon_open:
        return _no("bola", "resource is public (no auth required) — data exposure, not object-level authz")
    return _no("bola", "could not cross-access another user's object with our token")


def _llm_judge(llm, objective, ev):
    prompt = (
        "You are a STRICT security-finding validator. Decide ONLY from the EVIDENCE "
        "whether the objective was concretely achieved on the live target.\n"
        "Rules:\n"
        "- Default to NOT verified. Verify ONLY on direct, positive proof in the evidence.\n"
        "- Connection errors, closed ports, timeouts, 'unreachable', or no response body => NOT verified.\n"
        "- 'likely', guesses, or errors that merely hint at a possibility => NOT verified.\n\n"
        f"OBJECTIVE:\n{objective}\n\nEVIDENCE:\n{ev[:6000]}\n\n"
        'Reply with ONLY JSON: {"verified": true|false, "reason": "<one sentence>"}'
    )
    text, _ = llm.complete_json([{"role": "user", "content": prompt}])
    try:
        d = json.loads(text)
        return _ok("llm-judge", d.get("reason", "")) if d.get("verified") \
            else _no("llm-judge", d.get("reason", "no concrete proof"))
    except Exception:
        return _no("llm-judge", "validator response unparseable; defaulting to not verified")


def validate(log, llm=None, want_role="admin", vuln_class=None, actor_id=None):
    ev = _evidence(log)
    objective = log.get("objective", "")

    if vuln_class in ("auth", None):
        for m in _JWT.finditer(ev):
            role = _role_of(_decode_jwt(m.group(0)))
            if role and (want_role in (None, "any") or role == want_role):
                return _ok("jwt-decode", f"captured JWT decodes to role='{role}'")
        if vuln_class == "auth":
            return _no("jwt-decode", "no JWT with the required role was captured")

    if vuln_class == "sqli":
        if _sqlmap_confirmed(ev):
            return _ok("sqlmap", "sqlmap identified an injection point")
        m = _SQLERR.search(ev)
        if m:
            return _ok("sql-error", f"database error in response: {m.group(0)!r}")
        return _no("sql-error", "no SQL error or sqlmap confirmation observed")

    if vuln_class == "xss":
        if "BROWSER-XSS-FIRED" in ev:
            return _ok("browser-exec", "payload executed in a real browser (dialog fired)")
        if _xss_reflected(ev):
            return _ok("reflection", "payload reflected unescaped in response body")
        return _no("reflection", "no server reflection and no browser execution")

    if vuln_class == "ci":
        m = _CMD_RE.search(ev)
        if m:
            return _ok("cmd-exec", f"command output in response: {m.group(0)!r}")
        return _no("cmd-exec", "no command output observed")

    if vuln_class == "lfi":
        if _LFI_RE.search(ev):
            return _ok("file-read", "/etc/passwd contents present in response")
        return _no("file-read", "no sensitive file contents observed")

    if vuln_class == "ssti":
        if _SSTI_RESULT in ev:
            return _ok("ssti-eval", "injected template expression was evaluated (1337*31337)")
        return _no("ssti-eval", "template expression was not evaluated")

    if vuln_class == "bola":
        return _bola_hit(log)

    if vuln_class == "dataexp":
        n = len(_SENS_RE.findall(ev))
        if n:
            return _ok("data-exposure", f"response exposes {n} credential/PII field(s)")
        return _no("data-exposure", "no credential/PII fields found in the response")

    if vuln_class == "massassign":
        m = re.search(r"MASSASSIGN-USER=(\S+)", ev)
        hit = _massassign_hit(log, m.group(1) if m else None)
        if hit:
            return _ok("mass-assignment", hit)
        return _no("mass-assignment", "injected privileged field was not granted to our account")

    if vuln_class == "idor":
        hit = _idor_hit(log, actor_id)
        if hit:
            return _ok("idor-ownercheck", hit)
        if not _server_responded(log):
            return _no("no-contact", "no HTTP response from target; cannot verify")
        if llm is not None and ev.strip():
            return _llm_judge(llm, objective, ev)
        return _no("idor", "no resource owned by another user was observed")

    if not _server_responded(log):
        return _no("no-contact", "no HTTP response from target; cannot verify")
    if llm is not None and ev.strip():
        return _llm_judge(llm, objective, ev)
    return _no("none", "no verifier available")

