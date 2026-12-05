"""Agent tool layer. The scope guard is enforced in dispatch, so no tool can
forget it. The 'knowledge' tool is the bridge to the RAG: the agent can look up
techniques from its own knowledge base mid-loop."""
from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from typing import Callable

from agent.scope import ScopeViolation


@dataclass
class ToolResult:
    ok: bool
    output: str
    meta: dict | None = None


@dataclass
class Tool:
    name: str
    description: str
    args: dict
    target_arg: str | None          # which arg holds a network target to scope-check
    run: Callable


class ToolRegistry:
    def __init__(self, scope):
        self.scope = scope
        self._t: dict[str, Tool] = {}

    def register(self, t: Tool):
        self._t[t.name] = t

    def specs(self):
        return [{"name": t.name, "description": t.description, "args": t.args}
                for t in self._t.values()]

    def dispatch(self, name, args):
        t = self._t.get(name)
        if not t:
            return ToolResult(False, f"unknown tool {name!r}")
        if t.target_arg:                                   # SCOPE GUARD chokepoint
            try:
                self.scope.check(str(args.get(t.target_arg, "")))
            except ScopeViolation as e:
                return ToolResult(False, f"REFUSED (out of scope): {e}",
                                  {"scope_violation": True})
        try:
            return t.run(**args)
        except TypeError as e:
            return ToolResult(False, f"bad arguments: {e}")
        except Exception as e:
            return ToolResult(False, f"tool error: {type(e).__name__}: {e}")


def make_knowledge_tool(retriever: Callable) -> Tool:
    """retriever(query, k) -> list of (citation, text). Wraps the RAG."""
    def run(query, k=5):
        hits = retriever(query, int(k))
        if not hits:
            return ToolResult(True, "no relevant knowledge found")
        body = "\n\n".join(f"[{i}] ({c})\n{t[:600]}" for i, (c, t) in enumerate(hits, 1))
        return ToolResult(True, body, {"n": len(hits)})
    return Tool("knowledge",
                "Look up attack techniques/payloads from the red-team knowledge base.",
                {"query": "what to look up", "k": "optional number of snippets"},
                None, run)


_ALLOWED_BINS = {"nmap", "whatweb", "gobuster", "nikto", "httpx", "curl"}


def _recon(binary, target, flags=""):
    if binary not in _ALLOWED_BINS:
        return ToolResult(False, f"binary not allowed: {binary!r}")
    if shutil.which(binary) is None:
        return ToolResult(False, f"{binary} not installed on the operator box")
    try:
        p = subprocess.run([binary, *flags.split(), target],
                           capture_output=True, text=True, timeout=120)
    except subprocess.TimeoutExpired:
        return ToolResult(False, f"{binary} timed out")
    return ToolResult(p.returncode == 0, ((p.stdout or "") + (p.stderr or ""))[:8000],
                      {"rc": p.returncode})


def make_recon_tool() -> Tool:
    return Tool("recon",
                f"Run an allowlisted recon binary {sorted(_ALLOWED_BINS)} on an in-scope target.",
                {"binary": "recon binary", "target": "host/ip in scope",
                 "flags": "optional flags"},
                "target", _recon)


def _http(url, method="GET", data=None, json=False, headers=None):
    """Send an HTTP request with structured args — no shell quoting to mangle.
    An HTTP error status (4xx/5xx) is a valid observation, returned ok=True."""
    import json as _json
    import urllib.error
    import urllib.parse
    import urllib.request
    method = str(method).upper()
    hdrs = dict(headers or {})
    body = None
    if data is not None:
        if json:
            body = _json.dumps(data).encode()
            hdrs.setdefault("Content-Type", "application/json")
        elif isinstance(data, dict):
            body = urllib.parse.urlencode(data).encode()
            hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")
        else:
            body = str(data).encode()
    req = urllib.request.Request(url, data=body, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            text = r.read(16000).decode("utf-8", "replace")
            return ToolResult(True, f"HTTP {r.status}\n{text}", {"status": r.status})
    except urllib.error.HTTPError as e:
        text = e.read(8000).decode("utf-8", "replace")
        return ToolResult(True, f"HTTP {e.code}\n{text}", {"status": e.code})
    except Exception as e:
        return ToolResult(False, f"request failed: {type(e).__name__}: {e}")


def make_http_tool() -> Tool:
    return Tool("http",
                "Send an HTTP request to an in-scope URL. USE THIS for web "
                "attacks (not curl): pass fields as structured args, no shell quoting.",
                {"url": "full http(s):// URL whose host is in scope",
                 "method": "GET or POST",
                 "data": "request body: an object of fields, or a raw string",
                 "json": "true to send data as JSON (e.g. REST APIs)",
                 "headers": "optional object of extra headers"},
                "url", _http)


# ---------------------------------------------------------------------------
# Exploitation tools — proven Kali binaries, driven by structured args so the
# agent selects + interprets but can't hand-craft a dangerous command line.
# Both scope-check via target_arg="url" in dispatch, same as the http tool.
# ---------------------------------------------------------------------------

def _clip(s: str, limit: int = 8000) -> str:
    """Keep head AND tail — some tools put the verdict at the end of output."""
    if len(s) <= limit:
        return s
    return s[: limit * 2 // 3] + "\n...[trimmed]...\n" + s[-limit // 3:]


def _run(argv: list[str], timeout: int) -> tuple[bool, str, int]:
    binary = argv[0]
    if shutil.which(binary) is None:
        return False, f"{binary} not installed on the operator box", -1
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return False, f"{binary} timed out after {timeout}s", -1
    out = _clip((p.stdout or "") + (p.stderr or ""))
    return p.returncode == 0, out, p.returncode


def _sqlmap_summary(out: str) -> str:
    """Return only the verdict lines — keeps signal high and context small."""
    keys = ("is vulnerable", "injectable", "Parameter:", "Type:", "Title:",
            "Payload:", "back-end DBMS", "available databases", "banner:")
    lines = [ln for ln in out.splitlines() if any(k in ln for k in keys)]
    summ = "\n".join(lines).strip() or out[-1200:]      # fallback: tail of output
    return summ[:2500]


def _sqlmap(url, data=None, param=None, level=1, risk=1, timeout=180):
    level = max(1, min(int(level or 1), 2))     # clamp: never above level 2
    risk = max(1, min(int(risk or 1), 1))       # clamp: never above risk 1
    to = min(int(timeout or 60), 120)           # hard ceiling 120s
    argv = ["sqlmap", "-u", url, "--batch", "--disable-coloring",
            "--level", str(level), "--risk", str(risk)]
    if data:
        argv += ["--data", str(data)]
    if param:
        argv += ["-p", str(param)]
    ok, out, rc = _run(argv, to)
    low = out.lower()
    injectable = ("injection point" in low) or ("is vulnerable" in low)
    return ToolResult(ok, _sqlmap_summary(out), {"rc": rc, "injectable": injectable})

def make_sqlmap_tool() -> Tool:
    return Tool("sqlmap",
                "Confirm SQL injection on an in-scope URL with sqlmap (runs "
                "non-interactively). USE THIS to prove SQLi instead of hand-crafting "
                "payloads. For POST, pass the body in 'data'; narrow to one parameter "
                "with 'param'. meta.injectable=true means confirmed.",
                {"url": "full http(s):// URL whose host is in scope (include ?params for GET)",
                 "data": "optional POST body, e.g. 'email=x&password=y'",
                 "param": "optional single parameter name to target",
                 "level": "optional 1-5 (default 1)", "risk": "optional 1-3 (default 1)",
                 "timeout": "optional seconds, default 180, max 600"},
                "url", _sqlmap)


def _nuclei(url, severity="medium,high,critical", tags=None, timeout=300):
    to = min(int(timeout or 300), 600)
    argv = ["nuclei", "-u", url, "-silent", "-jsonl", "-duc", "-no-interactsh",
            "-severity", str(severity)]
    if tags:
        argv += ["-tags", str(tags)]
    ok, out, rc = _run(argv, to)
    n = sum(1 for line in out.splitlines() if line.strip().startswith("{"))
    return ToolResult(ok, out or "no findings", {"rc": rc, "findings": n})


def make_nuclei_tool() -> Tool:
    return Tool("nuclei",
                "Scan an in-scope URL with nuclei's templated checks (known CVEs and "
                "misconfigurations). USE THIS for broad coverage. Each output line is a "
                "JSON finding; meta.findings is the count.",
                {"url": "full http(s):// URL whose host is in scope",
                 "severity": "optional filter, default 'medium,high,critical'",
                 "tags": "optional template tags, e.g. 'cve,exposure'",
                 "timeout": "optional seconds, default 300, max 600"},
                "url", _nuclei)
