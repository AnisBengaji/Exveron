"""Create a disposable low-privilege account on the target and log in, so authz
tests (IDOR) use a real non-admin identity instead of the admin-bypass token.
Only ever points at the in-scope lab target under assessment."""
from __future__ import annotations

import base64
import json
import time
import urllib.error
import urllib.request


def _post_json(url, obj):
    data = json.dumps(obj).encode()
    req = urllib.request.Request(url, data=data, method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except Exception as e:
        return None, str(e)


def _jwt_uid(token):
    try:
        p = token.split(".")[1]
        p += "=" * (-len(p) % 4)
        d = json.loads(base64.urlsafe_b64decode(p))
        return (d.get("data") or d).get("id")
    except Exception:
        return None


def ensure_lowpriv_session(base, verbose=True):
    """Register a fresh user and log in. Returns (token, user_id) or (None, None)."""
    email = f"redteam_{int(time.time())}@lab.local"
    pw = "Redteam123!"
    _post_json(base + "/api/Users", {"email": email, "password": pw, "passwordRepeat": pw})
    st, body = _post_json(base + "/rest/user/login", {"email": email, "password": pw})
    token = None
    try:
        token = json.loads(body).get("authentication", {}).get("token")
    except Exception:
        pass
    uid = _jwt_uid(token) if token else None
    if verbose:
        print(f"[identity] low-priv user {email} -> uid={uid}, token={'yes' if token else 'no'}")
    return token, uid
