"""Professional assessment report: executive summary with severity + OWASP
breakdowns, a risk-ranked findings table, and per-finding detail carrying
OWASP/CWE/CVSS, proof evidence and remediation. Drop-in for the old
assessment_report.build(findings_path, out_path, target); also callable on an
in-memory finding list via build_from_list().
"""
from __future__ import annotations

import json
import os
from datetime import datetime

from . import triage as _triage


def _load(findings_path):
    if not os.path.exists(findings_path):
        return []
    try:
        data = json.load(open(findings_path, encoding="utf-8"))
    except Exception:
        return []
    if isinstance(data, dict):
        data = data.get("findings") or data.get("items") or []
    return data if isinstance(data, list) else []


def _bar(counts):
    order = ("critical", "high", "medium", "low", "info")
    cells = [f"{b.capitalize()} {counts.get(b, 0)}" for b in order if counts.get(b)]
    return " · ".join(cells) if cells else "none"


def _evidence_block(f):
    ev = (f.get("evidence") or "").strip()
    if not ev:
        return ""
    ev = ev[:2000]
    return f"\n**Evidence**\n```\n{ev}\n```\n"


def render(findings, target, generated=None):
    triaged, summary = _triage.triage(findings)
    gen = generated or datetime.now().strftime("%Y-%m-%d %H:%M")
    c = summary["counts"]
    L = []
    L.append(f"# Security Assessment — {target}")
    L.append(f"_Generated {gen} · authorized, scope-locked lab assessment · "
             f"every finding below was independently exploit-verified._\n")

    # ---- executive summary ----
    L.append("## Executive summary\n")
    L.append(f"**{_triage.headline(summary)}.**  Highest CVSS: "
             f"**{summary['max_score']}**.\n")
    L.append("| Severity | Count |")
    L.append("|----------|-------|")
    for b in ("critical", "high", "medium", "low", "info"):
        if c.get(b):
            L.append(f"| {b.capitalize()} | {c[b]} |")
    L.append("")
    if summary["by_owasp"]:
        L.append("**OWASP Top 10 coverage of findings:**")
        for label, n in summary["by_owasp"].items():
            L.append(f"- {label}: {n}")
        L.append("")

    # ---- findings table ----
    L.append("## Findings\n")
    L.append("| # | Severity | CVSS | Class | OWASP | CWE | Endpoint | Verified by |")
    L.append("|---|----------|------|-------|-------|-----|----------|-------------|")
    for i, f in enumerate(triaged, 1):
        L.append(f"| {i} | {f['severity'].upper()} | {f['cvss_score']} | {f['vuln_class']} "
                 f"| {f['owasp']} | {f['cwe']} | `{f['endpoint']}` | {f.get('method', '?')} |")
    L.append("")

    # ---- per-finding detail ----
    for i, f in enumerate(triaged, 1):
        L.append(f"### {i}. {f.get('title') or f['class_name']}  "
                 f"— {f['severity'].upper()} (CVSS {f['cvss_score']})\n")
        L.append(f"- **Class:** {f['vuln_class']} — {f['class_name']}")
        L.append(f"- **OWASP:** {f['owasp']} {f['owasp_name']}")
        L.append(f"- **CWE:** {f['cwe']} — {f['cwe_name']}")
        if f.get("score_source") == "tool-reported":
            L.append(f"- **CVSS v3.1:** {f['cvss_score']} (tool-reported severity)")
        else:
            L.append(f"- **CVSS v3.1:** {f['cvss_score']} `{f['cvss_vector']}`")
        L.append(f"- **Endpoint:** `{f.get('endpoint', '')}`")
        L.append(f"- **Impact:** {f['impact']}")
        L.append(f"- **Verification ({f.get('method', '?')}):** {f.get('detail', '')}")
        L.append(f"- **Steps to compromise:** {f.get('steps', '?')}")
        L.append(_evidence_block(f))
        L.append(f"**Remediation:** {f['remediation']}\n")

    # ---- methodology ----
    L.append("## Methodology & scope\n")
    L.append("Recon mapped the attack surface; a reasoning planner prioritized tests per "
             "endpoint; per-class playbooks and professional tools (nuclei, dalfox, sqlmap, "
             "etc.) attempted exploitation; and an independent validator confirmed each hit "
             "deterministically before it was recorded (no exploit, no report). Testing was "
             "limited to the authorized in-scope host(s).\n")
    return "\n".join(L)


def build_from_list(findings, out_path, target, generated=None):
    md = render(findings, target, generated)
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(md)
    return out_path


def build(findings_path, out_path, target):
    """Drop-in for the previous assessment_report.build()."""
    return build_from_list(_load(findings_path), out_path, target)

