"""Generic credentialed login — capture a session token from an arbitrary web
app, so authenticated tests (IDOR, chaining) work beyond Juice Shop's
auto-registration. Given creds (and optionally a login URL), it tries JSON and
form encodings with common field-name pairs, extracts a JWT/token from the
response, and decodes it for the user id + role. Requests go through the scoped
http tool, so the scope guard still applies. Nonexistent paths are pruned fast.
"""
from __future__ import annotations

import base64
import json
import re

_JWT = re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
_LOGIN_PATHS = ["/rest/user/login", "/login", "/api/login", "/api/auth/login",
                "/auth/login", "/api/session", "/api/sessions", "/session",
                "/user/login", "/api/v1/login", "/signin", "/api/signin"]
_USER_FIELDS = ["email", "username", "user"]          # top 3
_PASS_FIELDS = ["password", "passwd"]                 # top 2
_TOKEN_KEYS = ["token", "accessToken", "access_token", "jwt", "id_token", "authToken"]
_DEAD = ("HTTP 404", "HTTP 405")                      # path/method absent -> skip rest
# NOTE: HTTP 400/401/422 mean "bad request / bad creds", NOT a dead path — keep
# trying other field names and encodings (VAmPI returns 400 for the wrong fields).


def _parse_creds(creds):
    if isinstance(creds, (list, tuple)) and len(creds) == 2:
        return str(creds[0]), str(creds[1])
    s = str(creds)
    return (s.split(":", 1)[0], s.split(":", 1)[1]) if ":" in s else (s, "")


def _decode_jwt(tok):
    try:
        payload = tok.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload))
    except Exception:
        return {}


def _token_from(output):
    out = output or ""
    m = _JWT.search(out)
    if m:
        return m.group(0)
    body = out.split("\n", 1)[1] if "\n" in out else out
    try:
        d = json.loads(body)
    except Exception:
        return None

    def find(o):
        if isinstance(o, dict):
            for k in _TOKEN_KEYS:
                if isinstance(o.get(k), str) and o[k]:
                    return o[k]
            for v in o.values():
                r = find(v)
                if r:
                    return r
        elif isinstance(o, list):
            for v in o:
                r = find(v)
                if r:
                    return r
        return None
    return find(d)


def _uid_role(tok):
    p = _decode_jwt(tok)
    data = p.get("data") if isinstance(p.get("data"), dict) else p
    uid = None
    if isinstance(data, dict):
        for k in ("id", "userId", "user_id", "uid", "sub"):
            if k in data:
                uid = data[k]
                break
    role = None
    for src in (data, p):
        if isinstance(src, dict) and "role" in src:
            role = src["role"]
            break
    return uid, role


def login_with_creds(tools, base, creds, login_url=None, verbose=True):
    """Return (token, uid, role) or (None, None, None). Stops at first success."""
    user, pw = _parse_creds(creds)
    urls = [login_url] if login_url else [base.rstrip("/") + p for p in _LOGIN_PATHS]
    for url in urls:
        if not url:
            continue
        if "://" not in url:
            url = base.rstrip("/") + "/" + url.lstrip("/")
        dead = False
        for uf in _USER_FIELDS:
            if dead:
                break
            for pf in _PASS_FIELDS:
                if dead:
                    break
                for use_json in (True, False):
                    try:
                        res = tools.dispatch("http", {"url": url, "method": "POST",
                                             "data": {uf: user, pf: pw}, "json": use_json})
                    except Exception:
                        continue
                    out = getattr(res, "output", "") or ""
                    if any(code in out for code in _DEAD):
                        dead = True       # this path/shape is invalid; skip its combos
                        break
                    tok = _token_from(out)
                    if tok:
                        uid, role = _uid_role(tok)
                        if verbose:
                            print(f"    [login] token via {url} "
                                  f"({uf}/{pf}, {'json' if use_json else 'form'}) "
                                  f"uid={uid} role={role}")
                        return tok, uid, role
    if verbose:
        print(f"    [login] no token with provided creds (tried {len([u for u in urls if u])} url(s))")
    return None, None, None

