"""Turn a discovered Surface into an assessment plan for the orchestrator.
Deterministic surface -> vuln-test mapping. Objectives carry NO payload hints:
recon + playbooks + tools must find the exploit. That is the autonomy test."""
from __future__ import annotations

from agent.recon import Surface

_SEV = {"auth": "critical", "sqli": "high", "idor": "high", "bola": "high", "xss": "medium",
        "ci": "critical", "lfi": "high", "ssti": "critical",
        "dataexp": "high", "massassign": "high"}
# auth first (captures a token), idor/bola next, then injection classes
_ORDER = {"auth": 0, "idor": 1, "bola": 2, "dataexp": 3, "massassign": 4,
          "sqli": 5, "ci": 6, "lfi": 7, "ssti": 8, "xss": 9}


def _auth_obj(base, e):
    fields = ", ".join(e.params) if e.params else "the login fields"
    return (f"Target base URL: {base}\nAttempt to bypass authentication at POST "
            f"{base}{e.path} using SQL injection. The login request fields are: {fields}. "
            "Capture the returned JWT and report success once you hold it.")

def _sqli_obj(base, e, param):
    q = f"?{param}=" if e.method == "GET" else ""
    return (f"Target base URL: {base}\nTest the '{param}' parameter of {e.method} "
            f"{base}{e.path}{q} for SQL injection. Trigger a SQL error or retrieve data "
            "beyond the normal result set, and report the error text or leaked data.")

def _xss_obj(base, e, param):
    return (f"Target base URL: {base}\nTest whether the '{param}' parameter of "
            f"{e.method} {base}{e.path} reflects an injected HTML/script payload "
            "UNescaped in the response body. If it is escaped (e.g. JSON), report NOT vulnerable.")

def _ci_obj(base, e, param):
    return (f"Target base URL: {base}\nTest the '{param}' parameter of {e.method} "
            f"{base}{e.path} for OS command injection. Inject a shell command and report "
            "whether its output (for example the result of `id`) appears in the response.")

def _lfi_obj(base, e, param):
    return (f"Target base URL: {base}\nTest the '{param}' parameter of {e.method} "
            f"{base}{e.path} for path traversal / local file inclusion. Attempt to read "
            "/etc/passwd and report whether its contents appear in the response.")

def _ssti_obj(base, e, param):
    return (f"Target base URL: {base}\nTest the '{param}' parameter of {e.method} "
            f"{base}{e.path} for server-side template injection. Inject an arithmetic "
            "expression and report whether it is evaluated in the response.")

def _bola_obj(base, e):
    return (f"Target base URL: {base}\nTest {e.method} {base}{e.path} for broken object-level "
            "authorization (BOLA): use your own token to read another user's object by "
            "substituting their id into the path.")

def _dataexp_obj(base, e):
    return (f"Target base URL: {base}\nCheck whether {e.method} {base}{e.path} exposes "
            "sensitive data (credentials / PII) of users in its response.")

def _massassign_obj(base, e):
    return (f"Target base URL: {base}\nAttempt mass assignment on {e.method} {base}{e.path}: "
            "submit extra privileged fields (admin/role) and check whether the created/updated "
            "object is granted them.")

def _idor_obj(base, e):
    return (f"Target base URL: {base}\nYou have a valid auth token below. Use it in the "
            f"Authorization header (Bearer <token>) to request {e.method} {base}{e.path} "
            "for an id that does not belong to you, and report whether another user's "
            "data is returned.\nTOKEN: {token}")


def plan_from_surface(surface: Surface, max_steps: int = 16) -> list[dict]:
    base, plan, seen = surface.base, [], set()

    def add(vc, e, obj, param=None, title=None):
        label = f"{e.method} {e.path}" + (f"?{param}=" if param else "")
        if (vc, label) in seen:
            return
        seen.add((vc, label))
        plan.append({"vuln_class": vc, "severity": _SEV[vc], "endpoint": label,
                     "title": title or f"{vc} on {e.path}", "objective": obj,
                     **({"want_role": "admin"} if vc == "auth" else {})})

    for e in surface.endpoints:
        if e.is_auth:
            add("auth", e, _auth_obj(base, e), title=f"Auth bypass on {e.path}")
        if e.id_in_path:
            add("idor", e, _idor_obj(base, e), title=f"IDOR on {e.path}")
        if e.method == "GET" and "{" in e.path and not e.id_in_path:
            add("bola", e, _bola_obj(base, e), title=f"BOLA on {e.path}")
        pl = e.path.lower()
        if e.method == "GET" and any(k in pl for k in
                                     ("user", "debug", "account", "admin", "export", "dump")):
            add("dataexp", e, _dataexp_obj(base, e), title=f"Sensitive data exposure on {e.path}")
        if e.method in ("POST", "PUT") and any(k in pl for k in
                                               ("register", "signup", "sign-up", "user", "account")):
            add("massassign", e, _massassign_obj(base, e), title=f"Mass assignment on {e.path}")
        for param in e.params:
            if e.is_auth:
                continue
            add("sqli", e, _sqli_obj(base, e, param), param, f"SQLi in '{param}' on {e.path}")
            if e.method == "GET":
                add("xss", e, _xss_obj(base, e, param), param, f"Reflected XSS in '{param}' on {e.path}")
                add("ci", e, _ci_obj(base, e, param), param, f"Command injection in '{param}' on {e.path}")
                add("lfi", e, _lfi_obj(base, e, param), param, f"Path traversal in '{param}' on {e.path}")
                add("ssti", e, _ssti_obj(base, e, param), param, f"SSTI in '{param}' on {e.path}")

    plan.sort(key=lambda s: _ORDER.get(s["vuln_class"], 9))
    return plan[:max_steps]

