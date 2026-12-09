"""End-to-end check of the playbook engine against the REAL validator.

A mock tool layer simulates a vulnerable vs. a safe app; for each class we run
build_playbook -> run_objective -> validate() and assert the validator VERIFIES
on the vulnerable app and REJECTS on the safe one. No Ollama, no network.
This proves the engine emits exactly the evidence/markers validator.py keys on.
"""
import base64
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agent.tools import ToolResult
from agent.playbook import build_playbook, run_objective
from agent.validator import validate


def _jwt(role="admin", uid=1):
    b = lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).rstrip(b"=").decode()
    return f"{b({'alg':'HS256','typ':'JWT'})}.{b({'data':{'id':uid,'role':role}})}.sig"


def _resp(status, body):
    return ToolResult(True, f"HTTP {status}\n{body}", {"status": status})


class FakeTools:
    """Minimal ToolRegistry stand-in: returns canned responses per class/profile."""
    def __init__(self, vc, vuln):
        self.vc, self.vuln = vc, vuln

    def dispatch(self, name, args):
        if name == "sqlmap":
            out = "sqlmap: injection point found" if self.vuln else "sqlmap: no injection found"
            return ToolResult(True, out, {"injectable": self.vuln})
        if name != "http":
            return ToolResult(True, "ok", {})
        url = args.get("url", "")
        method = args.get("method", "GET")
        authed = bool((args.get("headers") or {}).get("Authorization"))
        return self._http(url, method, authed)

    def _http(self, url, method, authed):
        vc, vuln = self.vc, self.vuln
        if vc == "auth":
            return _resp(200, json.dumps({"authentication": {"token": _jwt()}})) if vuln \
                else _resp(401, json.dumps({"error": "invalid credentials"}))
        if vc == "sqli":
            return _resp(500, 'SQLITE_ERROR: unrecognized token near "\'"') if vuln \
                else _resp(200, json.dumps({"results": []}))
        if vc == "xss":
            return _resp(200, "<!doctype html><html><body>q=<script>alert(1)</script></body></html>") if vuln \
                else _resp(200, json.dumps({"q": "<script>alert(1)</script>"}))  # echoed in JSON = not executable
        if vc == "ci":
            return _resp(200, "ping output\nuid=0(root) gid=0(root) groups=0(root)") if vuln \
                else _resp(200, "usage: ping [-c count] host")
        if vc == "lfi":
            return _resp(200, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:") if vuln \
                else _resp(404, "file not found")
        if vc == "ssti":
            return _resp(200, "Hello, your result is 41890969 today") if vuln \
                else _resp(200, "Hello, {{1337*31337}} today")  # not evaluated
        if vc == "dataexp":
            return _resp(200, json.dumps([{"email": "a@b.c", "password": "hunter2"}])) if vuln \
                else _resp(200, json.dumps([{"email": "a@b.c"}]))
        if vc == "massassign":
            if method in ("POST", "PUT"):
                return _resp(201, json.dumps({"status": "created"}))
            seg = url.rstrip("/").split("/")[-1]
            if seg.startswith("exv_"):
                role = "admin" if vuln else "user"
                return _resp(200, json.dumps({"username": seg, "role": role, "email": f"{seg}@lab.local"}))
            return _resp(404, "not found")
        if vc == "idor":
            vid = url.rstrip("/").split("/")[-1]
            owner = vid if vuln else "7"      # vuln: object owned by the id we asked for (!= actor 7)
            return _resp(200, json.dumps({"id": vid, "UserId": owner, "items": []}))
        if vc == "bola":
            vid = url.rstrip("/").split("/")[-1]
            if authed:
                return _resp(200, json.dumps({"id": vid, "secret": "victim-secret"}))
            return _resp(200, json.dumps({"id": vid, "secret": "x"})) if not vuln \
                else _resp(401, "unauthorized")   # vuln: anon denied -> object IS access-controlled
        return _resp(404, "nope")


CASES = {
    "auth":       {"endpoint": "POST /rest/user/login", "want_role": "admin"},
    "sqli":       {"endpoint": "GET /rest/products/search?q="},
    "xss":        {"endpoint": "GET /search?q="},
    "ci":         {"endpoint": "GET /ping?host="},
    "lfi":        {"endpoint": "GET /download?file="},
    "ssti":       {"endpoint": "GET /render?name="},
    "dataexp":    {"endpoint": "GET /api/Users"},
    "massassign": {"endpoint": "POST /users/v1/register"},
    "idor":       {"endpoint": "GET /rest/basket/7", "actor": "7"},
    "bola":       {"endpoint": "GET /books/v1/{book}"},
}


def _run(vc, vuln):
    spec = CASES[vc]
    step = {"vuln_class": vc, "severity": "high", "endpoint": spec["endpoint"],
            "title": f"{vc} test", "objective": f"Target base URL: http://t.lab\nTest {vc}.",
            "want_role": spec.get("want_role", "admin")}
    pb = build_playbook(FakeTools(vc, vuln))
    log = run_objective(pb, step, "http://t.lab", pb_token=_jwt(role="user", uid=7),
                        target="t.lab", actor=spec.get("actor"))
    v = validate(log, llm=None, want_role=step["want_role"], vuln_class=vc, actor_id=spec.get("actor"))
    verified = v["verified"] if isinstance(v, dict) else bool(v)
    return verified, (v.get("method") if isinstance(v, dict) else "?")


def main():
    passed = total = 0
    for vc in CASES:
        for vuln, want in ((True, True), (False, False)):
            total += 1
            got, method = _run(vc, vuln)
            ok = (got == want)
            passed += ok
            label = "vuln" if vuln else "safe"
            tag = "PASS" if ok else "FAIL"
            print(f"  {tag}  {vc:10} [{label}]  -> verified={got} ({method}); expected {want}")
    print(f"\n{passed}/{total} passed")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
