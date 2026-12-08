"""Browser-backed verification for client-side / DOM XSS. HTTP reflection can't
see payloads that execute only after the page's JavaScript renders them, so this
loads the page in headless Chromium and watches for the payload to actually fire
a dialog (alert/confirm/prompt). Runs Playwright in a subprocess to stay clear of
any event loop in the caller. If Playwright/Chromium aren't installed, callers
skip the browser check gracefully.

The browser check tests the ENDPOINT UNDER TEST, not a fixed route: for a given
(base, path, param, payload) it builds a few candidate URLs — the direct
endpoint and the common SPA hash-route mirrors of it — and reports which one (if
any) fired. That keeps real DOM-XSS sinks (e.g. a search view) verifiable while
not crediting an unrelated endpoint with a dialog that fired somewhere else.
"""
from __future__ import annotations

import os
import subprocess
import sys
import urllib.parse

# Optional explicit hint (comma-separated) for apps whose client route you know,
# e.g. EXVERON_XSS_CLIENT_ROUTE="/#/search?q=".  A trailing '=' means "append the
# raw payload here"; otherwise the param is appended as a query arg.
XSS_CLIENT_ROUTE = "/#/search?q="   # kept for back-compat; tried as a default hint

_SCRIPT = r"""
import sys
from playwright.sync_api import sync_playwright
url = sys.argv[1]
fired = {"v": False}
try:
    with sync_playwright() as pw:
        b = pw.chromium.launch(headless=True, args=["--no-sandbox", "--disable-gpu"])
        pg = b.new_page()
        pg.on("dialog", lambda d: (fired.__setitem__("v", True), d.dismiss()))
        try:
            pg.goto(url, wait_until="load", timeout=8000)
            pg.wait_for_timeout(2500)
        except Exception as e:
            sys.stderr.write(f"nav: {e}\n")
        b.close()
except Exception as e:
    sys.stderr.write(f"pw: {e}\n")
print("FIRED" if fired["v"] else "NOPE")
"""


def browser_available() -> bool:
    try:
        import playwright  # noqa: F401
        return True
    except Exception:
        return False


def _q(p: str) -> str:
    return urllib.parse.quote(p, safe="")


def build_xss_urls(base, path, param, payload, client_routes=None):
    """Candidate URLs to test for DOM/reflected XSS on ONE endpoint, ordered.

    Includes the direct endpoint and the common SPA hash-route mirrors of the
    same path (e.g. /rest/products/search -> /#/search). Only routes derived
    from THIS path (plus any explicit hints) are tried, so an endpoint is never
    credited with a dialog that fired on an unrelated route.
    """
    base = (base or "").rstrip("/")
    param = param or "q"
    enc = _q(payload)
    qp = f"{param}={enc}"
    path = "/" + (path or "").lstrip("/")
    seg = [s for s in path.split("/") if s]
    last = seg[-1] if seg else ""

    urls = []
    def add(u):
        if u and u not in urls:
            urls.append(u)

    add(f"{base}{path}?{qp}")                 # 1. direct endpoint
    add(f"{base}/#{path}?{qp}")               # 2. hash-routed full path
    if last:
        add(f"{base}/#/{last}?{qp}")          # 3. hash-routed last segment (SPA view)

    routes = list(client_routes or [])
    env = os.environ.get("EXVERON_XSS_CLIENT_ROUTE")
    if env:
        routes += [r for r in env.split(",") if r.strip()]
    for r in routes:
        r = r.strip()
        r2 = r if r.startswith("http") else base + ("" if r.startswith("/") else "/") + r
        if r2.endswith("="):                  # hint wants the raw payload appended
            add(f"{r2}{enc}")
        else:
            joiner = "&" if "?" in r2 else "?"
            add(f"{r2}{joiner}{qp}")
    return urls


def verify_xss(url: str, timeout: int = 15):
    """Load one url in headless Chromium; return (fired: bool, detail: str)."""
    try:
        p = subprocess.run([sys.executable, "-c", _SCRIPT, url],
                           capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return False, "browser timed out"
    except Exception as e:
        return False, f"browser error: {type(e).__name__}: {e}"
    fired = "FIRED" in (p.stdout or "")
    detail = (p.stderr or "").strip()[-160:] or (p.stdout or "").strip()
    return fired, detail


def verify_xss_endpoint(base, path, param, payload, client_routes=None, timeout=15):
    """Try the endpoint's candidate URLs; return (fired, fired_url, detail).

    fired_url is the URL that actually executed the payload (or the first
    candidate, for the negative case so the evidence shows what was tested).
    """
    cands = build_xss_urls(base, path, param, payload, client_routes)
    for u in cands:
        fired, detail = verify_xss(u, timeout=timeout)
        if fired:
            return True, u, detail
    return False, (cands[0] if cands else ""), "no execution on any candidate route"

