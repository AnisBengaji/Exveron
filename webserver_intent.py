"""Natural-language intent routing for the Exveron web UI.

One chat box does two things: answer cybersecurity questions (RAG chat), or
launch a scope-locked web pentest when the user says so in plain language
("pentest http://juice.acme.lab", "scan localhost:5000 for sqli", ...).

This module is PURE (stdlib + agent.scope only): no FastAPI, no LLM, no network.
That keeps the routing logic unit-testable offline, and keeps the scope guard —
the project's core safety property — enforced before any assessment is launched.
The web UI cannot be talked out of scope any more than the agent's tools can.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

from agent.scope import Scope, ScopeViolation

# verbs/phrases that signal the user wants an assessment launched, not a Q&A
_PENTEST_VERBS = (
    "pentest", "pen test", "pen-test", "pentesting", "penetration test",
    "attack", "exploit", "assess", "assessment", "scan", "audit",
    "hack", "break into", "compromise", "find vulnerabilit", "look for vuln",
    "test the security", "security test", "test this target", "run a test",
)

# a full URL, or a bare host[:port][/path], or a bare IP[:port]
_URL_RE = re.compile(r"\bhttps?://[^\s'\"<>]+", re.I)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b")
_HOSTPORT_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}(?::\d{1,5})?(?:/[^\s'\"<>]*)?",
    re.I,
)
_LOCAL_RE = re.compile(r"\blocalhost(?::\d{1,5})?(?:/[^\s'\"<>]*)?", re.I)

# option phrases
_PRO_RE = re.compile(r"\b(pro tools|professional tools|thorough|deep scan|full scan|be thorough)\b", re.I)
_AGGR_RE = re.compile(r"\b(aggressiv\w*|sqlmap|brute\w*|intrusive)\b", re.I)
_CREDS_RE = re.compile(r"\b(?:as|login as|credentials?|creds?|using)\s+([^\s:/@]+):(\S+)", re.I)

_KNOWN_CLASSES = ("auth", "sqli", "xss", "idor", "bola", "ci", "command injection",
                  "lfi", "path traversal", "ssti", "dataexp", "data exposure",
                  "massassign", "mass assignment")


@dataclass
class Intent:
    mode: str                         # "chat" | "pentest" | "pentest_needs_target"
    target: str | None = None         # raw target token as the user wrote it
    base: str | None = None           # normalized base URL to assess
    scoped_ip: str | None = None      # resolved in-scope IP (proof it passed the guard)
    options: dict = field(default_factory=dict)
    note: str = ""                    # human-readable explanation / refusal reason


def _has_verb(text: str) -> bool:
    t = text.lower()
    return any(v in t for v in _PENTEST_VERBS)


def extract_target(text: str) -> str | None:
    """First target-looking token in the message: URL > localhost > IP > host[:port]."""
    m = _URL_RE.search(text)
    if m:
        return m.group(0).rstrip(".,;)")
    m = _LOCAL_RE.search(text)
    if m:
        return m.group(0).rstrip(".,;)")
    m = _IP_RE.search(text)
    if m:
        return m.group(0).rstrip(".,;)")
    m = _HOSTPORT_RE.search(text)
    if m:
        # avoid grabbing file names like "report.md" — require a known TLD-ish host
        tok = m.group(0).rstrip(".,;)")
        if "." in tok.split("/")[0]:
            return tok
    return None


def _to_base(target: str) -> str:
    """Normalize a raw target into a base URL the assessment can use."""
    t = target.strip()
    if "://" not in t:
        t = "http://" + t
    p = urlparse(t)
    scheme = p.scheme or "http"
    netloc = p.netloc or p.path.split("/")[0]
    return f"{scheme}://{netloc}"


def _parse_options(text: str) -> dict:
    opts: dict = {}
    if _PRO_RE.search(text):
        opts["pro"] = True
    if _AGGR_RE.search(text):
        opts["pro"] = True
        opts["pro_aggressive"] = True
    m = _CREDS_RE.search(text)
    if m:
        opts["creds"] = f"{m.group(1)}:{m.group(2)}"
    classes = [c for c in _KNOWN_CLASSES if re.search(r"\b" + re.escape(c) + r"\b", text, re.I)]
    if classes:
        opts["only_classes"] = sorted({_canon_class(c) for c in classes})
    return opts


def _canon_class(c: str) -> str:
    return {"command injection": "ci", "path traversal": "lfi",
            "data exposure": "dataexp", "mass assignment": "massassign"}.get(c.lower(), c.lower())


def classify(text: str, scope: Scope | None = None) -> Intent:
    """Route a message. If it's a pentest request, extract + scope-check the target.

    scope is REQUIRED to actually launch a pentest: a target that can't be proven
    in-scope is refused here, before any tool runs.
    """
    text = (text or "").strip()
    target = extract_target(text)
    verb = _has_verb(text)

    # a message that is essentially just a target (a pasted URL) is treated as a
    # pentest request too — that's the natural "here, go at this" gesture
    bare_target = bool(target) and len(text.split()) <= 3

    if not (verb or bare_target):
        return Intent(mode="chat", note="no pentest intent detected")

    if not target:
        return Intent(mode="pentest_needs_target",
                      note="You asked for a pentest but didn't give a target. "
                           "Reply with the URL or host, e.g. http://juice.acme.lab:3000")

    base = _to_base(target)
    opts = _parse_options(text)

    if scope is None:
        return Intent(mode="pentest", target=target, base=base, options=opts,
                      note="scope not configured")

    try:
        ip = scope.check(base)
    except ScopeViolation as e:
        return Intent(mode="pentest", target=target, base=base, options=opts,
                      note=f"REFUSED (out of scope): {e}. The target is not inside the "
                           f"authorized lab range, so I won't test it.")
    return Intent(mode="pentest", target=target, base=base, scoped_ip=ip, options=opts,
                  note="in scope")
