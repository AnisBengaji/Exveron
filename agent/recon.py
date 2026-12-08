"""Autonomous recon: map a target's attack surface so the planner can generate
objectives instead of a hardcoded methodology. nmap finds the web ports; then a
seed+swagger baseline plus real discovery (katana crawl, ffuf content discovery,
arjun param mining) builds the surface. Every external tool is optional — recon
degrades gracefully if one is missing. Deterministic; the agent does exploitation."""
from __future__ import annotations

import json
import os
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
_ID_RE = re.compile(r"/[A-Za-z][\w-]*/\d+(?:/|$)")
_NMAP_PORTS = "80,443,3000,8080,8000,8443,5000,8888,9000"
_WEB_PORTS = {80, 443, 3000, 8080, 8000, 8443, 5000, 8888, 9000}

_SEED_PATHS = [
    "/", "/robots.txt", "/sitemap.xml", "/api-docs", "/swagger.json",
    "/api-docs/swagger.json", "/rest/user/login", "/login", "/api/users",
    "/rest/user/whoami", "/rest/products/search?q=test", "/api/products",
    "/rest/products", "/rest/basket/1", "/api/baskets/1", "/ftp",
    "/metrics", "/admin", "/rest/admin/application-version",
    "/.well-known/security.txt",
    # common OpenAPI / Swagger spec locations (API targets)
    "/openapi.json", "/openapi", "/swagger/v1/swagger.json",
    "/v3/api-docs", "/v2/api-docs", "/api/openapi.json", "/api/swagger.json",
]

_WORDLISTS = [
    "/usr/share/seclists/Discovery/Web-Content/common.txt",
    "/usr/share/wordlists/dirb/common.txt",
    "/usr/share/wordlists/dirbuster/directory-list-2.3-small.txt",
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
            # read enough to hold a full OpenAPI/Swagger spec (was 20 KB -> truncated specs)
            return resp.status, resp.headers.get("Content-Type", ""), resp.read(1_000_000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, (e.headers.get("Content-Type", "") if e.headers else ""), ""
    except Exception:
        return None, "", ""


def _is_auth(path):
    # a login/auth endpoint anywhere, not only under /rest/ or /api/ (that was
    # Juice-Shop-shaped and missed APIs like /users/v1/login)
    p = (path or "").lower()
    return any(k in p for k in ("login", "signin", "sign-in", "authenticate",
                                "session", "oauth")) or p.endswith("/auth")


def _add(surface, seen, method, path, params, status=200, ctype=""):
    """Add/merge an endpoint. Dedups by (method, path); merges new params."""
    key = (method, path)
    if key in seen:
        for e in surface.endpoints:
            if e.method == method and e.path == path:
                e.params = list(dict.fromkeys(e.params + list(params)))
        return
    seen.add(key)
    surface.endpoints.append(Endpoint(
        method, path, status, list(dict.fromkeys(params)),
        id_in_path=(bool(_ID_RE.search(path)) and status in (200, 401, 403)),
        is_auth=_is_auth(path), ctype=ctype))


# ---- port / base discovery (nmap) -----------------------------------------

def _nmap_web_ports(host, verbose):
    if shutil.which("nmap") is None:
        if verbose: print("[recon] nmap not installed; falling back to HTTP probe")
        return []
    try:
        p = subprocess.run(["nmap", "-sV", "--open", "-p", _NMAP_PORTS, host],
                           capture_output=True, text=True, timeout=180)
    except Exception as e:
        if verbose: print(f"[recon] nmap failed ({type(e).__name__}); HTTP probe")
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
    for b in (f"http://{host}:3000", f"http://{host}", f"http://{host}:8080", f"https://{host}"):
        if _req(b + "/")[0] is not None:
            return [b]
    return []


# ---- baseline mapping (seed paths + swagger + forms) ----------------------

def _query_params(path):
    if "?" not in path:
        return [], path
    p, q = path.split("?", 1)
    return [kv.split("=", 1)[0] for kv in q.split("&") if kv], p


def _resolve_props(schema, components):
    """Property names from a schema, resolving a one-level $ref into components."""
    if not isinstance(schema, dict):
        return []
    if "$ref" in schema:
        name = str(schema["$ref"]).split("/")[-1]
        schema = components.get(name, {})
    return list((schema.get("properties") or {}).keys())


def _body_fields(meta, components):
    """Request-body JSON field names (e.g. a login's username/password)."""
    content = (meta.get("requestBody") or {}).get("content", {})
    for media in content.values():
        props = _resolve_props(media.get("schema", {}), components)
        if props:
            return props
    return []


def _parse_openapi(body):
    out = []
    try:
        spec = json.loads(body)
        components = (spec.get("components") or {}).get("schemas", {})
        for p, methods in spec.get("paths", {}).items():
            if not isinstance(methods, dict):
                continue
            for m, meta in methods.items():
                if m.upper() not in ("GET", "POST", "PUT", "DELETE") or not isinstance(meta, dict):
                    continue
                params = [pr.get("name") for pr in meta.get("parameters", []) if pr.get("name")]
                params += _body_fields(meta, components)      # POST/PUT body fields
                out.append((m.upper(), p, list(dict.fromkeys(params))))
    except Exception:
        pass
    return out


def _map_base(base, surface, seen):
    for raw in _SEED_PATHS:
        params, path = _query_params(raw)
        status, ctype, body = _req(base + raw)
        if status is None or status == 404:
            continue
        add_params = list(params)
        if "html" in ctype.lower() and body:
            fp = _FormParser()
            try: fp.feed(body)
            except Exception: pass
            add_params = list(dict.fromkeys(add_params + fp.inputs))
        if "json" in ctype.lower() and ('"paths"' in body or '"swagger"' in body or '"openapi"' in body):
            for m, p, prs in _parse_openapi(body):
                _add(surface, seen, m, p, prs)
        if not add_params:
            if "search" in path:
                add_params = ["q"]
            elif _is_auth(path):
                add_params = ["email", "password"]
        _add(surface, seen, "GET", path, add_params, status, ctype)


def _probe_login(base, surface, seen):
    for lp in ("/rest/user/login", "/api/users/login", "/users/v1/login", "/api/login"):
        if any(e.path == lp for e in surface.endpoints):
            continue
        st, ct, _ = _req(base + lp, method="POST")
        if st in (200, 400, 401, 403, 422):
            _add(surface, seen, "POST", lp, ["email", "password"], st, ct)
            for e in surface.endpoints:
                if e.path == lp:
                    e.is_auth = True


# ---- real discovery (katana / ffuf / arjun) -------------------------------

def _crawl_katana(base, surface, seen, verbose):
    if shutil.which("katana") is None:
        if verbose: print("[recon] katana not installed; skipping crawl")
        return
    try:
        p = subprocess.run(["katana", "-u", base, "-d", "2", "-jc", "-silent", "-timeout", "10"],
                           capture_output=True, text=True, timeout=150)
    except Exception as e:
        if verbose: print(f"[recon] katana failed ({type(e).__name__})")
        return
    n = 0
    for line in p.stdout.splitlines():
        line = line.strip()
        if not line.startswith(base):
            continue
        u = urllib.parse.urlparse(line)
        path = u.path or "/"
        params = [kv.split("=", 1)[0] for kv in u.query.split("&") if kv]
        _add(surface, seen, "GET", path, params)
        n += 1
    if verbose: print(f"[recon] katana crawled {n} url(s)")


def _wordlist():
    for w in _WORDLISTS:
        if os.path.exists(w):
            return w
    return None


def _ffuf_discover(base, surface, seen, verbose):
    if shutil.which("ffuf") is None:
        if verbose: print("[recon] ffuf not installed; skipping content discovery")
        return
    wl = _wordlist()
    if not wl:
        if verbose: print("[recon] no wordlist found; skipping ffuf")
        return
    out = "/tmp/ffuf_recon.json"
    try:
        subprocess.run(["ffuf", "-u", f"{base}/FUZZ", "-w", wl, "-ac",
                        "-mc", "200,204,301,302,307,401,403,405", "-t", "40",
                        "-of", "json", "-o", out, "-s"],
                       capture_output=True, text=True, timeout=180)
        data = json.loads(open(out).read())
    except Exception as e:
        if verbose: print(f"[recon] ffuf skipped ({type(e).__name__})")
        return
    n = 0
    for r in data.get("results", []):
        fuzz = r.get("input", {}).get("FUZZ", "")
        if not fuzz:
            continue
        status = r.get("status", 200)
        ctype = (r.get("content-type") or "").lower()
        if status == 200 and "html" in ctype:
            continue                       # SPA catch-all shell, not a real endpoint
        _add(surface, seen, "GET", "/" + fuzz.lstrip("/"), [], status, ctype)
        n += 1
    if verbose: print(f"[recon] ffuf found {n} path(s)")

def _arjun_found(data):
    out = []
    if isinstance(data, dict):
        for v in data.values():
            if isinstance(v, list):
                out += [x for x in v if isinstance(x, str)]
            elif isinstance(v, dict) and isinstance(v.get("params"), list):
                out += [x for x in v["params"] if isinstance(x, str)]
    return out


def _arjun_params(base, surface, verbose, max_targets=4):
    if shutil.which("arjun") is None:
        if verbose: print("[recon] arjun not installed; skipping param mining")
        return
    targets = [e for e in surface.endpoints
               if e.method == "GET" and not e.params and e.status == 200
               and ("/rest/" in e.path or "/api/" in e.path or "search" in e.path)][:max_targets]
    for e in targets:
        try:
            subprocess.run(["arjun", "-u", base + e.path, "-oJ", "/tmp/arjun.json", "-q"],
                           capture_output=True, text=True, timeout=120)
            found = _arjun_found(json.loads(open("/tmp/arjun.json").read()))
            if found:
                e.params = list(dict.fromkeys(e.params + found))
                if verbose: print(f"[recon] arjun: {e.path} params={found}")
        except Exception:
            continue


def recon(target, scope=None, verbose=True, base=None):
    """Map the target's surface. If `base` is given (e.g. http://localhost:5000),
    recon assesses exactly that service instead of auto-picking a port — so you
    can target one app among several running on the same host."""
    host = _host_of(target)
    if base:
        primary = base.rstrip("/")
        if _req(primary + "/")[0] is None:
            if verbose: print(f"[recon] provided base {primary} unreachable")
            return Surface(base=primary)
        bases = [primary]
    else:
        bases = _discover_bases(host, verbose)
        if not bases:
            if verbose: print(f"[recon] target {host} unreachable on any web port")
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
    _map_base(primary, surface, seen)          # seed + swagger + forms baseline
    _probe_login(primary, surface, seen)
    _crawl_katana(primary, surface, seen, verbose)   # real crawl
    _ffuf_discover(primary, surface, seen, verbose)  # content discovery
    _arjun_params(primary, surface, verbose)         # param mining
    if verbose:
        print("[recon]\n" + surface.summary())
    return surface

