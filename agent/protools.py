"""Exveron professional-tool layer.

RedAmon's model: don't hand-craft exploits, *orchestrate industry tools* and let
a deterministic layer confirm the results. This module wraps real security tools
(nuclei, dalfox, sqlmap, commix, tplmap, nikto, whatweb, httpx, wpscan,
testssl.sh, ffuf, gobuster, feroxbuster, katana, nmap, hydra) behind:

  * a fail-closed scope guard (a tool never fires at a host outside scope),
  * an approval gate for aggressive tools (RedAmon's Tool Confirmation),
  * per-tool timeouts + rate limits,
  * an output parser that returns normalized findings.

Findings are dicts:
  {vuln_class, severity, title, endpoint, method, detail, evidence,
   verified: bool, confirmed: bool, source: <tool>, kind: 'vuln'|'info'}

Nothing here reports a vuln unless the tool asserts it (a matcher hit, an
injection point, a triggered PoC). Informational tools (fingerprint, crawl,
content discovery, TLS notes) return kind='info' and never become a Finding on
their own -- they feed the attack-surface graph instead.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from typing import Callable, Optional
from urllib.parse import urlparse

# ---------------------------------------------------------------------------
# severity / class normalization
# ---------------------------------------------------------------------------
_SEV_MAP = {
    "critical": "critical", "crit": "critical",
    "high": "high",
    "medium": "medium", "med": "medium", "moderate": "medium",
    "low": "low",
    "info": "info", "informational": "info", "unknown": "info", "none": "info",
    "ok": "info", "warn": "low",
}
_SEV_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
_VERIFY_SEV = {"critical", "high", "medium"}   # nuclei matches at/above medium = finding


def _sev(s: str) -> str:
    return _SEV_MAP.get(str(s or "info").strip().lower(), "info")


# nuclei tag -> our vuln_class
_TAG_CLASS = [
    (("sqli", "sql-injection", "error-sqli"), "sqli"),
    (("xss", "dom-xss", "rxss"), "xss"),
    (("rce", "cmdi", "command-injection", "oscmd"), "ci"),
    (("ssti", "template-injection"), "ssti"),
    (("lfi", "traversal", "path-traversal", "fileread"), "lfi"),
    (("ssrf",), "ssrf"),
    (("default-login", "defaultlogin", "auth-bypass", "weak-cred"), "auth"),
    (("idor",), "idor"),
    (("exposure", "exposures", "disclosure", "misconfig", "config",
      "cve", "takeover", "injection"), "misc"),
]


def _class_from_tags(tags, fallback="misc"):
    joined = ",".join(tags).lower() if isinstance(tags, (list, tuple)) else str(tags).lower()
    for keys, cls in _TAG_CLASS:
        if any(k in joined for k in keys):
            return cls
    return fallback


# ---------------------------------------------------------------------------
# scope guard (fails closed)
# ---------------------------------------------------------------------------
def _host_port(s: str):
    if not s:
        return None, None
    if "://" in s:
        u = urlparse(s)
        return (u.hostname, u.port)
    seg = s.strip().split("/", 1)[0]
    if seg.count(":") == 1:
        h, p = seg.split(":", 1)
        try:
            return h, int(p)
        except ValueError:
            return h, None
    return seg, None


def in_scope(url_or_host: str, scope) -> bool:
    """True only if we can positively prove the host is allowed. Unknown => False."""
    host, _ = _host_port(url_or_host)
    if not host or scope is None:
        return False
    if callable(scope):
        try:
            return bool(scope(url_or_host)) or bool(scope(host))
        except Exception:
            return False
    # a scope method may grant scope, but its falsy/raising result never vetoes
    # a positive host match below (guards against signature mismatches).
    for attr in ("in_scope", "allows", "contains", "is_allowed"):
        f = getattr(scope, attr, None)
        if callable(f):
            for arg in (url_or_host, host):
                try:
                    if f(arg):
                        return True
                except Exception:
                    pass
    hosts = None
    if isinstance(scope, str):
        hosts = [scope]
    elif isinstance(scope, (set, list, tuple)):
        hosts = list(scope)
    else:
        for attr in ("hosts", "allowed", "targets", "domains", "allowlist"):
            v = getattr(scope, attr, None)
            if v:
                hosts = list(v)
                break
    if not hosts:
        return False
    norm = {(_host_port(h)[0] or h) for h in hosts}
    return host in norm or any(host == h or host.endswith("." + h) for h in norm)


# ---------------------------------------------------------------------------
# tool specs
# ---------------------------------------------------------------------------
@dataclass
class ToolSpec:
    name: str
    binary: str
    kind: str                       # 'vuln' | 'info'
    build: Callable                 # ctx -> (cmd:list[str], outfile:str|None)
    parse: Callable                 # (stdout, stderr, outfile, ctx) -> list[dict]
    aggressive: bool = False        # requires approval
    timeout: int = 180
    classes: tuple = ()             # advisory
    needs: tuple = ()               # extra ctx keys required (e.g. wordlist)
    stream: bool = False            # inherit terminal (live output); parse from outfile


@dataclass
class ProResult:
    tool: str
    ok: bool = False
    refused: bool = False
    installed: bool = True
    findings: list = field(default_factory=list)
    raw: str = ""
    error: str = ""


def _wordlist(ctx):
    wl = ctx.get("wordlist") or os.environ.get("EXVERON_WORDLIST")
    if wl and os.path.exists(wl):
        return wl
    for p in ("/usr/share/seclists/Discovery/Web-Content/common.txt",
              "/usr/share/wordlists/dirb/common.txt",
              "/usr/share/dirb/wordlists/common.txt"):
        if os.path.exists(p):
            return p
    return None


# ---- parsers --------------------------------------------------------------
def _p_nuclei(out, err, of, ctx):
    res = []
    text = ""
    if of and os.path.exists(of):
        text = open(of, encoding="utf-8", errors="replace").read()
    text = text or out or ""
    for line in text.splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            d = json.loads(line)
        except Exception:
            continue
        info = d.get("info", {}) or {}
        sev = _sev(info.get("severity"))
        tags = info.get("tags", [])
        cls = _class_from_tags(tags)
        at = d.get("matched-at") or d.get("host") or ctx["url"]
        tid = d.get("template-id", "?")
        name = info.get("name", tid)
        verified = sev in _VERIFY_SEV
        res.append({
            "vuln_class": cls, "severity": sev, "title": f"{name} [{tid}]",
            "endpoint": at, "method": f"nuclei:{tid}",
            "detail": f"nuclei matched '{name}' (severity={sev}, tags={','.join(tags) if isinstance(tags, list) else tags}) at {at}",
            "evidence": (d.get("extracted-results") and " | ".join(map(str, d["extracted-results"])) or at),
            "verified": verified, "confirmed": verified, "source": "nuclei", "kind": "vuln",
        })
    return res


def _p_dalfox(out, err, of, ctx):
    res = []
    raw = ""
    if of and os.path.exists(of):
        raw = open(of, encoding="utf-8", errors="replace").read()
    raw = raw or out or ""
    items = []
    raw = raw.strip()
    try:
        obj = json.loads(raw)
        items = obj if isinstance(obj, list) else obj.get("pocs", obj.get("results", []))
    except Exception:
        for line in raw.splitlines():
            line = line.strip()
            if line.startswith("{"):
                try:
                    items.append(json.loads(line))
                except Exception:
                    pass
    for it in items:
        if not isinstance(it, dict):
            continue
        typ = str(it.get("type", "")).upper()           # V=verified, R=reflected, G=grep
        confirmed = typ == "V"
        sev = _sev(it.get("severity", "high" if confirmed else "medium"))
        poc = it.get("data") or it.get("poc") or ctx["url"]
        res.append({
            "vuln_class": "xss", "severity": sev,
            "title": f"XSS via dalfox ({it.get('param', '?')})",
            "endpoint": poc, "method": f"dalfox:{typ or 'R'}",
            "detail": it.get("message_str") or it.get("message") or f"dalfox PoC ({typ})",
            "evidence": f"param={it.get('param')} payload={it.get('payload')} poc={poc}",
            "verified": confirmed, "confirmed": confirmed, "source": "dalfox", "kind": "vuln",
        })
    return res


def _p_sqlmap(out, err, of, ctx):
    text = (out or "") + "\n" + (err or "")
    low = text.lower()
    hit = ("is vulnerable" in low or "sqlmap identified" in low or
           ("parameter:" in low and "payload:" in low) or "injection point(s)" in low)
    if not hit:
        return []
    params = re.findall(r"Parameter: (\S+)", text)
    types = re.findall(r"Type: (.+)", text)
    return [{
        "vuln_class": "sqli", "severity": "high",
        "title": f"SQL injection ({', '.join(params) or 'confirmed'})",
        "endpoint": ctx["url"], "method": "sqlmap",
        "detail": "sqlmap confirmed an injection point: " + "; ".join(types[:3]),
        "evidence": "\n".join(l for l in text.splitlines() if "Payload:" in l or "Type:" in l)[:1500],
        "verified": True, "confirmed": True, "source": "sqlmap", "kind": "vuln",
    }]


def _p_commix(out, err, of, ctx):
    text = (out or "") + "\n" + (err or "")
    low = text.lower()
    if "vulnerable" not in low and "command execution" not in low and "os_shell" not in low:
        return []
    return [{
        "vuln_class": "ci", "severity": "critical",
        "title": "OS command injection (commix)",
        "endpoint": ctx["url"], "method": "commix",
        "detail": "commix confirmed command execution on the target.",
        "evidence": "\n".join(l for l in text.splitlines()
                              if "vulnerable" in l.lower() or "parameter" in l.lower())[:1500],
        "verified": True, "confirmed": True, "source": "commix", "kind": "vuln",
    }]


def _p_tplmap(out, err, of, ctx):
    text = (out or "") + "\n" + (err or "")
    low = text.lower()
    if "injection point" not in low and "plugin" not in low and "template" not in low:
        return []
    if "injection point" not in low and "ssti" not in low:
        return []
    engine = re.search(r"[Tt]emplate engine:? (\S+)", text)
    return [{
        "vuln_class": "ssti", "severity": "high",
        "title": f"Server-side template injection (tplmap{', ' + engine.group(1) if engine else ''})",
        "endpoint": ctx["url"], "method": "tplmap",
        "detail": "tplmap identified a template injection point.",
        "evidence": "\n".join(l for l in text.splitlines() if "injection" in l.lower())[:1200],
        "verified": True, "confirmed": True, "source": "tplmap", "kind": "vuln",
    }]


def _p_nikto(out, err, of, ctx):
    res = []
    data = None
    if of and os.path.exists(of):
        try:
            data = json.loads(open(of, encoding="utf-8", errors="replace").read())
        except Exception:
            data = None
    vulns = []
    if isinstance(data, dict):
        vulns = data.get("vulnerabilities", [])
    elif isinstance(data, list):
        for d in data:
            vulns += (d.get("vulnerabilities", []) if isinstance(d, dict) else [])
    for v in vulns:
        if not isinstance(v, dict):
            continue
        res.append({
            "vuln_class": "misc", "severity": "low",
            "title": f"nikto: {str(v.get('msg', ''))[:70]}",
            "endpoint": v.get("url") or ctx["url"], "method": f"nikto:{v.get('id', '')}",
            "detail": v.get("msg", ""), "evidence": v.get("msg", ""),
            "verified": False, "confirmed": False, "source": "nikto", "kind": "info",
        })
    return res


def _p_whatweb(out, err, of, ctx):
    data = None
    if of and os.path.exists(of):
        try:
            data = json.loads(open(of, encoding="utf-8", errors="replace").read())
        except Exception:
            data = None
    if not data:
        return []
    entries = data if isinstance(data, list) else [data]
    techs = []
    for e in entries:
        plugins = (e or {}).get("plugins", {})
        techs += list(plugins.keys())
    techs = sorted(set(techs))
    if not techs:
        return []
    return [{
        "vuln_class": "info", "severity": "info", "title": "Technology fingerprint (whatweb)",
        "endpoint": ctx["url"], "method": "whatweb",
        "detail": "Detected: " + ", ".join(techs[:40]),
        "evidence": ", ".join(techs), "verified": False, "confirmed": False,
        "source": "whatweb", "kind": "info",
    }]


def _p_httpx(out, err, of, ctx):
    res = []
    for line in (out or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            d = json.loads(line)
        except Exception:
            continue
        res.append({
            "vuln_class": "info", "severity": "info",
            "title": f"HTTP probe {d.get('status_code', '')} {d.get('title', '')}".strip(),
            "endpoint": d.get("url") or ctx["url"], "method": "httpx",
            "detail": f"status={d.get('status_code')} server={d.get('webserver')} "
                      f"tech={','.join(d.get('tech', []) or [])}",
            "evidence": json.dumps({k: d.get(k) for k in
                                    ('status_code', 'webserver', 'tech', 'title') if k in d}),
            "verified": False, "confirmed": False, "source": "httpx", "kind": "info",
        })
    return res


def _p_wpscan(out, err, of, ctx):
    res = []
    data = None
    if of and os.path.exists(of):
        try:
            data = json.loads(open(of, encoding="utf-8", errors="replace").read())
        except Exception:
            data = None
    if not isinstance(data, dict):
        return []

    def _collect(node, where):
        for item in (node or {}).values() if isinstance(node, dict) else []:
            if not isinstance(item, dict):
                continue
            for v in item.get("vulnerabilities", []) or []:
                res.append({
                    "vuln_class": "misc", "severity": "high",
                    "title": f"WordPress vuln ({where}): {str(v.get('title', ''))[:60]}",
                    "endpoint": ctx["url"], "method": "wpscan",
                    "detail": v.get("title", ""),
                    "evidence": json.dumps(v.get("references", {}))[:800],
                    "verified": True, "confirmed": True, "source": "wpscan", "kind": "vuln",
                })
    _collect(data.get("plugins"), "plugin")
    _collect(data.get("themes"), "theme")
    ver = data.get("version") or {}
    for v in ver.get("vulnerabilities", []) or []:
        res.append({
            "vuln_class": "misc", "severity": "high",
            "title": f"WordPress core vuln: {str(v.get('title', ''))[:60]}",
            "endpoint": ctx["url"], "method": "wpscan", "detail": v.get("title", ""),
            "evidence": json.dumps(v.get("references", {}))[:800],
            "verified": True, "confirmed": True, "source": "wpscan", "kind": "vuln",
        })
    return res


def _p_testssl(out, err, of, ctx):
    res = []
    data = None
    if of and os.path.exists(of):
        try:
            data = json.loads(open(of, encoding="utf-8", errors="replace").read())
        except Exception:
            data = None
    items = data if isinstance(data, list) else (data or {}).get("scanResult", [])
    for it in items or []:
        if not isinstance(it, dict):
            continue
        sev = _sev(it.get("severity"))
        if sev not in ("high", "critical"):
            continue
        res.append({
            "vuln_class": "tls", "severity": sev,
            "title": f"TLS issue: {it.get('id', '')}",
            "endpoint": ctx["url"], "method": f"testssl:{it.get('id', '')}",
            "detail": it.get("finding", ""), "evidence": it.get("finding", ""),
            "verified": True, "confirmed": True, "source": "testssl", "kind": "vuln",
        })
    return res


def _p_ffuf(out, err, of, ctx):
    data = None
    if of and os.path.exists(of):
        try:
            data = json.loads(open(of, encoding="utf-8", errors="replace").read())
        except Exception:
            data = None
    results = (data or {}).get("results", []) if isinstance(data, dict) else []
    paths = []
    for r in results:
        u = r.get("url") or ""
        paths.append(f"{u} [{r.get('status')}]")
    if not paths:
        return []
    return [{
        "vuln_class": "info", "severity": "info",
        "title": f"Content discovery (ffuf): {len(paths)} path(s)",
        "endpoint": ctx["url"], "method": "ffuf",
        "detail": "; ".join(paths[:40]), "evidence": "\n".join(paths),
        "verified": False, "confirmed": False, "source": "ffuf", "kind": "info",
    }]


def _p_gobuster(out, err, of, ctx):
    text = out or ""
    if of and os.path.exists(of):
        text = open(of, encoding="utf-8", errors="replace").read() or text
    paths = [l.strip() for l in text.splitlines() if l.strip().startswith("/")]
    if not paths:
        return []
    return [{
        "vuln_class": "info", "severity": "info",
        "title": f"Content discovery (gobuster): {len(paths)} path(s)",
        "endpoint": ctx["url"], "method": "gobuster",
        "detail": "; ".join(paths[:40]), "evidence": "\n".join(paths),
        "verified": False, "confirmed": False, "source": "gobuster", "kind": "info",
    }]


def _p_feroxbuster(out, err, of, ctx):
    text = ""
    if of and os.path.exists(of):
        text = open(of, encoding="utf-8", errors="replace").read()
    text = text or out or ""
    paths = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            d = json.loads(line)
        except Exception:
            continue
        if d.get("type") == "response" and d.get("url"):
            paths.append(f"{d['url']} [{d.get('status')}]")
    if not paths:
        return []
    return [{
        "vuln_class": "info", "severity": "info",
        "title": f"Content discovery (feroxbuster): {len(paths)} path(s)",
        "endpoint": ctx["url"], "method": "feroxbuster",
        "detail": "; ".join(paths[:40]), "evidence": "\n".join(paths),
        "verified": False, "confirmed": False, "source": "feroxbuster", "kind": "info",
    }]


def _p_katana(out, err, of, ctx):
    text = ""
    if of and os.path.exists(of):
        text = open(of, encoding="utf-8", errors="replace").read()
    text = text or out or ""
    urls = []
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                d = json.loads(line)
                u = (d.get("request") or {}).get("endpoint") or d.get("endpoint")
                if u:
                    urls.append(u)
                continue
            except Exception:
                pass
        if line.startswith("http"):
            urls.append(line)
    urls = list(dict.fromkeys(urls))
    if not urls:
        return []
    return [{
        "vuln_class": "info", "severity": "info",
        "title": f"Crawl (katana): {len(urls)} URL(s)",
        "endpoint": ctx["url"], "method": "katana",
        "detail": "; ".join(urls[:40]), "evidence": "\n".join(urls),
        "verified": False, "confirmed": False, "source": "katana", "kind": "info",
    }]


def _p_nmap(out, err, of, ctx):
    text = out or ""
    if of and os.path.exists(of):
        text = open(of, encoding="utf-8", errors="replace").read() or text
    ports = re.findall(r"(\d+)/open/", text) or re.findall(r"(\d+)/tcp\s+open", text)
    if not ports:
        return []
    ports = sorted(set(ports), key=int)
    return [{
        "vuln_class": "info", "severity": "info",
        "title": f"Open ports (nmap): {', '.join(ports)}",
        "endpoint": ctx.get("host") or ctx["url"], "method": "nmap",
        "detail": "open tcp ports: " + ", ".join(ports), "evidence": ", ".join(ports),
        "verified": False, "confirmed": False, "source": "nmap", "kind": "info",
    }]


def _p_hydra(out, err, of, ctx):
    text = out or ""
    if of and os.path.exists(of):
        text = open(of, encoding="utf-8", errors="replace").read() or text
    creds = re.findall(r"login:\s*(\S+)\s+password:\s*(\S+)", text)
    if not creds:
        return []
    return [{
        "vuln_class": "auth", "severity": "high",
        "title": f"Valid credentials found (hydra): {len(creds)}",
        "endpoint": ctx["url"], "method": "hydra",
        "detail": "; ".join(f"{u}:{p}" for u, p in creds[:10]),
        "evidence": "; ".join(f"{u}:{p}" for u, p in creds),
        "verified": True, "confirmed": True, "source": "hydra", "kind": "vuln",
    }]


# ---- command builders -----------------------------------------------------
def _b_nuclei(ctx):
    of = ctx["_tmp"]("nuclei.jsonl")
    return (["nuclei", "-u", ctx["url"], "-jsonl", "-o", of, "-duc", "-nc",
             "-stats", "-si", "15",
             "-severity", "low,medium,high,critical", "-timeout", "10",
             "-rate-limit", "50", "-no-interactsh"], of)


def _b_dalfox(ctx):
    of = ctx["_tmp"]("dalfox.json")
    return (["dalfox", "url", ctx["url"], "--format", "json", "-o", of,
             "--silence", "--no-spinner", "--skip-bav", "--worker", "10", "--delay", "50"], of)


def _b_sqlmap(ctx):
    td = ctx["_tmpdir"]()
    return (["sqlmap", "-u", ctx["url"], "--batch", "--level", "2", "--risk", "1",
             "--random-agent", "--timeout", "30", "--retries", "1",
             "--flush-session", "--output-dir", td], None)


def _b_commix(ctx):
    td = ctx["_tmpdir"]()
    return (["commix", "-u", ctx["url"], "--batch", "--output-dir", td], None)


def _b_tplmap(ctx):
    return (["tplmap", "-u", ctx["url"]], None)


def _b_nikto(ctx):
    of = ctx["_tmp"]("nikto.json")
    return (["nikto", "-h", ctx["url"], "-Format", "json", "-o", of,
             "-maxtime", "120", "-ask", "no"], of)


def _b_whatweb(ctx):
    of = ctx["_tmp"]("whatweb.json")
    return (["whatweb", ctx["url"], f"--log-json={of}", "--no-errors"], of)


def _b_httpx(ctx):
    return (["httpx", "-u", ctx["url"], "-json", "-silent", "-td", "-title",
             "-status-code", "-server"], None)


def _b_wpscan(ctx):
    of = ctx["_tmp"]("wpscan.json")
    return (["wpscan", "--url", ctx["url"], "--format", "json", "-o", of,
             "--no-banner", "--random-user-agent", "--disable-tls-checks"], of)


def _b_testssl(ctx):
    of = ctx["_tmp"]("testssl.json")
    host = ctx.get("host") or _host_port(ctx["url"])[0]
    port = _host_port(ctx["url"])[1] or 443
    return (["testssl.sh", "--jsonfile", of, "--quiet", "--color", "0",
             f"{host}:{port}"], of)


def _b_ffuf(ctx):
    wl = _wordlist(ctx)
    if not wl:
        raise FileNotFoundError("no wordlist found (set EXVERON_WORDLIST)")
    of = ctx["_tmp"]("ffuf.json")
    base = ctx["url"].rstrip("/")
    return (["ffuf", "-u", f"{base}/FUZZ", "-w", wl, "-of", "json", "-o", of,
             "-ac", "-mc", "200,204,301,302,307,401,403", "-rate", "100", "-s"], of)


def _b_gobuster(ctx):
    wl = _wordlist(ctx)
    if not wl:
        raise FileNotFoundError("no wordlist found (set EXVERON_WORDLIST)")
    of = ctx["_tmp"]("gobuster.txt")
    return (["gobuster", "dir", "-u", ctx["url"], "-w", wl, "-q", "-o", of,
             "-t", "30", "--no-error"], of)


def _b_feroxbuster(ctx):
    wl = _wordlist(ctx)
    of = ctx["_tmp"]("ferox.jsonl")
    cmd = ["feroxbuster", "-u", ctx["url"], "--json", "-o", of, "-q",
           "--rate-limit", "100", "-d", "2"]
    if wl:
        cmd += ["-w", wl]
    return (cmd, of)


def _b_katana(ctx):
    of = ctx["_tmp"]("katana.jsonl")
    return (["katana", "-u", ctx["url"], "-jsonl", "-o", of, "-silent", "-d", "2",
             "-rl", "100"], of)


def _b_nmap(ctx):
    of = ctx["_tmp"]("nmap.gnmap")
    host = ctx.get("host") or _host_port(ctx["url"])[0]
    return (["nmap", "-Pn", "-F", "--open", "-oG", of, host], of)


def _b_hydra(ctx):
    users = ctx.get("userlist") or os.environ.get("EXVERON_USERLIST")
    pwds = ctx.get("passlist") or os.environ.get("EXVERON_PASSLIST")
    service = ctx.get("hydra_service")
    if not (users and pwds and service):
        raise ValueError("hydra needs userlist, passlist and hydra_service in ctx/env")
    of = ctx["_tmp"]("hydra.txt")
    host = ctx.get("host") or _host_port(ctx["url"])[0]
    return (["hydra", "-L", users, "-P", pwds, "-o", of, "-f", host, service], of)


# ---- registry -------------------------------------------------------------
SPECS = {
    "nuclei":      ToolSpec("nuclei", "nuclei", "vuln", _b_nuclei, _p_nuclei, timeout=900, classes=("misc", "cve"), stream=True),
    "dalfox":      ToolSpec("dalfox", "dalfox", "vuln", _b_dalfox, _p_dalfox, timeout=300, classes=("xss",), stream=True),
    "sqlmap":      ToolSpec("sqlmap", "sqlmap", "vuln", _b_sqlmap, _p_sqlmap, aggressive=True, timeout=300, classes=("sqli",)),
    "commix":      ToolSpec("commix", "commix", "vuln", _b_commix, _p_commix, aggressive=True, timeout=300, classes=("ci",)),
    "tplmap":      ToolSpec("tplmap", "tplmap", "vuln", _b_tplmap, _p_tplmap, aggressive=True, timeout=240, classes=("ssti",)),
    "nikto":       ToolSpec("nikto", "nikto", "info", _b_nikto, _p_nikto, timeout=300, stream=True),
    "whatweb":     ToolSpec("whatweb", "whatweb", "info", _b_whatweb, _p_whatweb, timeout=90, stream=True),
    "httpx":       ToolSpec("httpx", "httpx", "info", _b_httpx, _p_httpx, timeout=90),
    "wpscan":      ToolSpec("wpscan", "wpscan", "vuln", _b_wpscan, _p_wpscan, timeout=300, stream=True),
    "testssl":     ToolSpec("testssl", "testssl.sh", "vuln", _b_testssl, _p_testssl, timeout=240, classes=("tls",), stream=True),
    "ffuf":        ToolSpec("ffuf", "ffuf", "info", _b_ffuf, _p_ffuf, timeout=300, needs=("wordlist",), stream=True),
    "gobuster":    ToolSpec("gobuster", "gobuster", "info", _b_gobuster, _p_gobuster, timeout=300, needs=("wordlist",), stream=True),
    "feroxbuster": ToolSpec("feroxbuster", "feroxbuster", "info", _b_feroxbuster, _p_feroxbuster, timeout=300, stream=True),
    "katana":      ToolSpec("katana", "katana", "info", _b_katana, _p_katana, timeout=180, stream=True),
    "nmap":        ToolSpec("nmap", "nmap", "info", _b_nmap, _p_nmap, timeout=180, stream=True),
    "hydra":       ToolSpec("hydra", "hydra", "vuln", _b_hydra, _p_hydra, aggressive=True, timeout=600, classes=("auth",), stream=True),
}

AGGRESSIVE = {n for n, s in SPECS.items() if s.aggressive}

# default web assessment set (sqlmap/commix/tplmap/hydra handled by playbook or gated)
DEFAULT_SELECT = ("whatweb", "nuclei", "dalfox", "nikto", "katana")


# ---------------------------------------------------------------------------
# runner
# ---------------------------------------------------------------------------
def available():
    """Map tool-name -> bool (installed on PATH)."""
    return {n: bool(shutil.which(s.binary)) for n, s in SPECS.items()}


def tool_status_text():
    av = available()
    ok = [n for n, v in av.items() if v]
    missing = [n for n, v in av.items() if not v]
    return (f"installed ({len(ok)}): {', '.join(sorted(ok)) or 'none'}\n"
            f"missing  ({len(missing)}): {', '.join(sorted(missing)) or 'none'}")


def _approved(name, url, approve, allow_aggressive):
    if name not in AGGRESSIVE:
        return True
    if allow_aggressive or os.environ.get("EXVERON_APPROVE_AGGRESSIVE") == "1":
        return True
    if callable(approve):
        try:
            return bool(approve(name, url))
        except Exception:
            return False
    return False


def run_tool(name, url, scope, base=None, extra=None, approve=None,
             allow_aggressive=False, timeout=None, verbose=True) -> ProResult:
    spec = SPECS.get(name)
    if spec is None:
        return ProResult(name, error=f"unknown tool {name!r}")
    if not in_scope(url, scope):
        if verbose:
            print(f"    [pro/{name}] REFUSED — {url} is outside scope (fail-closed)")
        return ProResult(name, refused=True, error="out of scope")
    if not shutil.which(spec.binary):
        if verbose:
            print(f"    [pro/{name}] not installed ({spec.binary})")
        return ProResult(name, installed=False, error="not installed")
    if not _approved(name, url, approve, allow_aggressive):
        if verbose:
            print(f"    [pro/{name}] held — aggressive tool needs approval "
                  f"(approve callback / EXVERON_APPROVE_AGGRESSIVE=1)")
        return ProResult(name, refused=True, error="awaiting approval")

    tmp = tempfile.mkdtemp(prefix=f"exv_{name}_")
    ctx = dict(extra or {})
    ctx.update({"url": url, "base": base or url,
                "host": _host_port(url)[0], "port": _host_port(url)[1],
                "_tmp": lambda fn: os.path.join(tmp, fn),
                "_tmpdir": lambda: tempfile.mkdtemp(dir=tmp)})
    try:
        cmd, outfile = spec.build(ctx)
    except Exception as e:
        shutil.rmtree(tmp, ignore_errors=True)
        return ProResult(name, error=f"build failed: {e}")

    if verbose:
        print(f"    [pro/{name}] $ {' '.join(cmd)}")
        if spec.stream:
            print(f"    [pro/{name}] live output below (findings parsed from file when done)…")
    try:
        if spec.stream:
            # inherit the terminal so progress shows live; parse from outfile
            subprocess.run(cmd, timeout=timeout or spec.timeout)
            out, err = "", ""
        else:
            proc = subprocess.run(cmd, capture_output=True, text=True,
                                  timeout=timeout or spec.timeout)
            out, err = proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as e:
        out = (e.stdout.decode() if isinstance(e.stdout, bytes) else e.stdout) or ""
        err = "TIMEOUT"
        if verbose:
            print(f"    [pro/{name}] hit {timeout or spec.timeout}s timeout; "
                  f"parsing whatever was written")
    except Exception as e:
        shutil.rmtree(tmp, ignore_errors=True)
        return ProResult(name, error=f"run failed: {e}")

    try:
        findings = spec.parse(out, err, outfile, ctx) or []
    except Exception as e:
        findings = []
        err = (err or "") + f"\nparse error: {e}"
    shutil.rmtree(tmp, ignore_errors=True)

    if verbose:
        v = sum(1 for f in findings if f.get("verified"))
        print(f"    [pro/{name}] -> {len(findings)} result(s), {v} verified")
    return ProResult(name, ok=True, findings=findings, raw=(out or "")[:4000], error=err or "")


def scan(url, scope, base=None, select=None, extra=None, approve=None,
         allow_aggressive=False, verbose=True):
    """Run a set of tools against one target; return (findings, results)."""
    names = list(select or DEFAULT_SELECT)
    findings, results = [], []
    for n in names:
        r = run_tool(n, url, scope, base=base, extra=extra, approve=approve,
                     allow_aggressive=allow_aggressive, verbose=verbose)
        results.append(r)
        findings.extend(r.findings)
    return findings, results


def sort_by_severity(findings):
    return sorted(findings, key=lambda f: _SEV_RANK.get(f.get("severity", "info"), 0),
                  reverse=True)

