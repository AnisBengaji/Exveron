"""Success memory: proven payloads per vuln class, persisted to disk. Playbooks
try remembered payloads first (reuse wins); reflection adds new ones — the agent
grows its own payload library across runs. This is the 'improve' half."""
import json
import os
import threading

_PATH = os.environ.get("EXVERUS_MEMORY", "memory.json")
_LOCK = threading.Lock()


def _load():
    try:
        with open(_PATH) as f:
            return json.load(f)
    except Exception:
        return {}


def recall(vuln_class):
    """Proven payloads for this class, most-recent win first."""
    return list(_load().get(vuln_class, []))


def remember(vuln_class, payload):
    if not payload:
        return
    with _LOCK:
        d = _load()
        lst = d.setdefault(vuln_class, [])
        if payload in lst:
            lst.remove(payload)
        lst.insert(0, payload)             # most recent win first
        d[vuln_class] = lst[:50]           # cap per class
        try:
            with open(_PATH, "w") as f:
                json.dump(d, f, indent=2)
        except Exception:
            pass
