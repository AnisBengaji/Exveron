"""Autonomous recon: map a target's attack surface so the planner can generate
objectives instead of reading a hardcoded methodology. Starts with an nmap
port/service scan to discover what is actually listening, then maps HTTP on the
web ports it finds. Deterministic and code-driven — the agent does exploitation."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from html.parser import HTMLParser

_UA = {"User-Agent": "recon/1.0"}
_TIMEOUT = 8
_ID_RE = re.compile(r"/\d+(?:/|$)")
_NMAP_PORTS = "80,443,3000,8080,8000,8443,5000,8888,9000"
_WEB_PORTS = {80, 443, 3000, 8080, 8000, 8443, 5000, 8888, 9000}

_SEED_PATHS = [
    "/", "/robots.txt", "/sitemap.xml", "/api-docs", "/swagger.json",
    "/api-docs/swagger.json", "/rest/user/login", "/login", "/api/users",
    "/rest/user/whoami", "/rest/products/search?q=test", "/api/products",
    "/rest/products", "/rest/basket/1", "/api/baskets/1", "/ftp",
    "/metrics", "/admin", "/rest/admin/application-version",
    "/.well-known/security.txt",
]


@dataclass
class Endpoint:
    method: str
    path: str
    status: int
    params: list[str] = field(default_factory=list)
    id_in_path: bool = False
    is_auth: bool = False
    ctype: str = ""


@dataclass
class Surface:
    base: str
    endpoints: list[Endpoint] = field(default_factory=list)

    def summary(self) -> str:
        lines = [f"base: {self.base}  ({len(self.endpoints)} live endpoints)"]
        for e in self.endpoints:
            tags = []
            if e.is_auth: tags.append("auth")
            if e.id_in_path: tags.append("id-in-path")
            if e.params: tags.append("params=" + ",".join(e.params))
            lines.append(f"  [{e.status}] {e.method} {e.path}  {' '.join(tags)}")
        return "\n".join(lines)


class _FormParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.inputs: list[str] = []
    def handle_starttag(self, tag, attrs):
        if tag in ("input", "textarea", "select"):
            d = dict(attrs)
            if d.get("name"):
                self.inputs.append(d["name"])


def _host_of(target):
    if "://" in target:
        return urllib.parse.urlparse(target).hostname or target
    return target.split(":")[0].rstrip("/")


def _req(url, method="GET"):
    try:
        r = urllib.request.Request(url, method=method, headers=_UA)
        with urllib.request.urlopen(r, timeout=_TIMEOUT) as resp:
            return resp.status, resp.headers.get("Content-Type", ""), resp.read(20000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, (e.headers.get("Content-Type", "") if e.headers else ""), ""
    except Exception:
        return None, "", ""


def _nmap_web_ports(host, verbose):
    """nmap -sV over common web ports; return [(port, service), ...] that are open."""
    if shutil.which("nmap") is None:
        if verbose:
            print("[recon] nmap not installed; falling back to HTTP probe")
        return []
    try:
        p = subprocess.run(["nmap", "-sV", "--open", "-p", _NMAP_PORTS, host],
                           capture_output=True, text=True, timeout=180)
    except Exception as e:
        if verbose:
            print(f"[recon] nmap failed ({type(e).__name__}); falling back to HTTP probe")
        return []
    ports = []
    for line in p.stdout.splitlines():
        m = re.match(r"(\d+)/tcp\s+open\s+(\S+)", line)
        if m:
            port, svc = int(m.group(1)), m.group(2).lower()
            if "http" in svc or port in _WEB_PORTS:
                ports.append((port, svc))
    if verbose and ports:
        print("[recon] nmap open web ports: " + ", ".join(f"{p}/{s}" for p, s in ports))
    return ports


def _discover_bases(host, verbose):
    bases = []
    for port, svc in _nmap_web_ports(host, verbose):
        scheme = "https" if ("ssl" in svc or "https" in svc or port in (443, 8443)) else "http"
        b = f"{scheme}://{host}:{port}"
        if _req(b + "/")[0] is not None:
            bases.append(b)
    if bases:
        return bases
    # fallback: probe common ports over HTTP directly
    for b in (f"http://{host}:3000", f"http://{host}", f"http://{host}:8080", f"https://{host}"):
        if _req(b + "/")[0] is not None:
            return [b]
    return []


def _query_params(path):
    if "?" not in path:
        return [], path
    p, q = path.split("?", 1)
    return [kv.split("=", 1)[0] for kv in q.split("&") if kv], p


def _parse_openapi(body):
    out = []
    try:
        spec = json.loads(body)
        for p, methods in spec.get("paths", {}).items():
            for m, meta in methods.items():
                if m.upper() not in ("GET", "POST", "PUT", "DELETE"):
                    continue
                params = [pr.get("name") for pr in meta.get("parameters", []) if pr.get("name")]
                out.append(Endpoint(m.upper(), p, 200, params,
                                    id_in_path=bool(_ID_RE.search(p)),
                                    is_auth=(("login" in p or "auth" in p)
                                             and ("/rest/" in p or "/api/" in p))))
    except Exception:
        pass
    return out


def _map_base(base, surface, seen):
    for raw in _SEED_PATHS:
        params, path = _query_params(raw)
        status, ctype, body = _req(base + raw)
        if status is None or status == 404:
            continue
        if ("GET", path) in seen:
            continue
        seen.add(("GET", path))

        ep = Endpoint("GET", path, status, list(params),
                      id_in_path=(bool(_ID_RE.search(path)) and status in (200, 401, 403)),
                      is_auth=(("login" in path or "auth" in path)
                               and ("/rest/" in path or "/api/" in path)),
                      ctype=ctype)

        if "html" in ctype.lower() and body:
            fp = _FormParser()
            try: fp.feed(body)
            except Exception: pass
            ep.params = list(dict.fromkeys(ep.params + fp.inputs))

        if "json" in ctype.lower() and ('"paths"' in body or '"swagger"' in body or '"openapi"' in body):
            for e2 in _parse_openapi(body):
                if (e2.method, e2.path) not in seen:
                    seen.add((e2.method, e2.path)); surface.endpoints.append(e2)

        if not ep.params:
            if "search" in path:
                ep.params = ["q"]
            elif ep.is_auth:
                ep.params = ["email", "password"]

        surface.endpoints.append(ep)


def _probe_login(base, surface, seen):
    """POST-probe known API login paths. Accept only auth-like responses
    (200/400/401/403/422); a 5xx means the route errors or doesn't exist."""
    for lp in ("/rest/user/login", "/api/users/login"):
        if any(e.path == lp for e in surface.endpoints):
            continue
        st, ct, _ = _req(base + lp, method="POST")
        if st in (200, 400, 401, 403, 422):
            surface.endpoints.append(
                Endpoint("POST", lp, st, ["email", "password"], is_auth=True, ctype=ct))
            seen.add(("POST", lp))


def recon(target, scope=None, verbose=True):
    host = _host_of(target)
    bases = _discover_bases(host, verbose)
    if not bases:
        if verbose:
            print(f"[recon] target {host} unreachable on any web port")
        return Surface(base=target)

    primary = next((b for b in bases if b.endswith(":3000")), bases[0])
    if verbose and len(bases) > 1:
        print(f"[recon] web services: {bases}  -> mapping {primary}")

    if scope is not None:
        from agent.scope import ScopeViolation
        try:
            scope.check(primary)
        except ScopeViolation as e:
            raise RuntimeError(f"recon target out of scope: {e}")

    surface = Surface(base=primary)
    seen = set()
    _map_base(primary, surface, seen)
    _probe_login(primary, surface, seen)
    if verbose:
        print("[recon]\n" + surface.summary())
    return surface
