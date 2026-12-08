"""Triage: turn raw verified findings into a scored, classified, de-duplicated,
risk-ranked set — the deterministic equivalent of RedAmon's AI-Triage stage.

Input is an iterable of finding dicts (the shape the orchestrator stores:
vuln_class, target, endpoint, severity, title, objective, verified, method,
detail, evidence, steps). Output is enriched findings carrying OWASP/CWE/CVSS +
remediation, ordered by risk, plus a summary with severity and OWASP breakdowns.
No I/O; safe to unit-test.
"""
from __future__ import annotations

from . import knowledge

_SEV_REP = {"critical": 9.8, "high": 8.0, "medium": 5.5, "low": 3.0, "info": 0.0}
_BAND_ORDER = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
# classes whose score is authoritative once exploit-verified; tool-reported
# classes (misc/tls/info) may carry a higher tool severity we should respect.
_AUTHORITATIVE = {"auth", "sqli", "xss", "idor", "ci", "lfi", "ssti", "ssrf"}


def _as_dict(f):
    if isinstance(f, dict):
        return dict(f)
    d = {}
    for k in ("vuln_class", "target", "endpoint", "severity", "title", "objective",
              "verified", "method", "detail", "evidence", "steps"):
        if hasattr(f, k):
            d[k] = getattr(f, k)
    return d


def _score(f, info):
    """Return (score, source). source is 'cvss-base' when the class's CVSS vector
    applies, or 'tool-reported' when a tool's own severity raised the score (so
    the report won't show a vector that understates it)."""
    base = float(info["cvss_score"])
    sev = str(f.get("severity", "")).lower()
    rep = _SEV_REP.get(sev)
    vc = (f.get("vuln_class") or "").lower()
    if vc not in _AUTHORITATIVE and rep is not None and rep > base:
        return rep, "tool-reported"
    return base, "cvss-base"


def triage(findings, verified_only=True):
    """Return (triaged_findings, summary). triaged_findings are enriched + sorted
    by CVSS score desc, then fewer steps-to-compromise first."""
    seen, out = set(), []
    for raw in findings or []:
        f = _as_dict(raw)
        if verified_only and not f.get("verified", False):
            continue
        key = ((f.get("vuln_class") or "").lower(), f.get("endpoint", ""))
        if key in seen:
            continue
        seen.add(key)

        info = knowledge.classify(f.get("vuln_class"))
        score, source = _score(f, info)
        band = knowledge.severity_band(score)
        f.update({
            "class_name": info["name"],
            "owasp": info["owasp"][0], "owasp_name": info["owasp"][1],
            "cwe": info["cwe"][0], "cwe_name": info["cwe"][1],
            "cvss_score": round(score, 1), "cvss_vector": info["cvss_vector"],
            "score_source": source,
            "severity": band, "impact": info["impact"],
            "remediation": info["remediation"],
        })
        out.append(f)

    out.sort(key=lambda f: (f["cvss_score"], -int(f.get("steps") or 0)), reverse=True)

    counts = {b: 0 for b in ("critical", "high", "medium", "low", "info")}
    by_owasp = {}
    for f in out:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        label = f"{f['owasp']} {f['owasp_name']}"
        by_owasp[label] = by_owasp.get(label, 0) + 1
    summary = {
        "total": len(out),
        "counts": counts,
        "by_owasp": dict(sorted(by_owasp.items(), key=lambda kv: -kv[1])),
        "max_score": max((f["cvss_score"] for f in out), default=0.0),
    }
    return out, summary


def headline(summary) -> str:
    """One-line severity breakdown for logs / executive summary."""
    c = summary["counts"]
    parts = [f"{c[b]} {b}" for b in ("critical", "high", "medium", "low", "info") if c.get(b)]
    return f"{summary['total']} finding(s)" + (": " + ", ".join(parts) if parts else "")

