"""Bridge the professional-tool layer into Exveron's findings store + graph.

A pro-tool finding becomes a verified Finding ONLY when the tool asserted it
(nuclei match >= medium, dalfox verified PoC, sqlmap/commix/tplmap/wpscan/hydra
confirmation, testssl high/critical). Everything else is informational and is
written to the attack-surface graph as surface, never as a reported vuln --
keeping the project's 'no exploit, no report' rule intact.
"""
from __future__ import annotations

from . import protools
from .findings import Finding


def _to_finding(f, target):
    return Finding(
        vuln_class=f.get("vuln_class", "misc"),
        target=str(target),
        endpoint=f.get("endpoint", ""),
        severity=f.get("severity", "medium"),
        title=f.get("title", "")[:120],
        objective=f"[{f.get('source', 'pro-tool')}] {f.get('detail', '')}"[:500],
        verified=True,
        method=f.get("method", f.get("source", "pro-tool")),
        detail=f.get("detail", ""),
        evidence=(f.get("evidence", "") or "")[:4000],
        steps=1,
    )


def run_pro_pass(target, scope, base, store, graph=None, select=None,
                 extra=None, approve=None, allow_aggressive=False, verbose=True):
    """Run professional tools, store verified findings, feed surface to the graph.

    Returns (summary_rows, notes) where summary_rows mirror the orchestrator's
    (vuln_class, endpoint, claimed, verified) tuples.
    """
    url = base or f"http://{target}:3000"
    if verbose:
        print(f"\n{'='*50}\n[pro] professional-tool pass on {url}")
        print(protools.tool_status_text())
    findings, results = protools.scan(url, scope, base=url, select=select,
                                      extra=extra, approve=approve,
                                      allow_aggressive=allow_aggressive, verbose=verbose)
    summary, notes = [], []
    for f in protools.sort_by_severity(findings):
        if f.get("verified"):
            added = store.add(_to_finding(f, target))
            if graph is not None and getattr(graph, "ok", False):
                try:
                    graph.add_finding(str(target), {
                        "vuln_class": f.get("vuln_class", "misc"),
                        "severity": f.get("severity", "medium"),
                        "endpoint": f.get("endpoint", ""),
                        "method": f.get("method", ""),
                        "title": f.get("title", "")})
                except Exception:
                    pass
            if verbose:
                print(f"  -> VERIFIED [{f.get('source')}] {f.get('vuln_class')} "
                      f"{f.get('severity')} :: {f.get('title')} (stored={added})")
            summary.append((f.get("vuln_class", "misc"), f.get("endpoint", ""), True, True))
        else:
            notes.append(f)

    # feed detected technologies into the graph (fingerprint -> tool/template targeting)
    if graph is not None and getattr(graph, "ok", False):
        techs = []
        for f in notes:
            if f.get("source") in ("whatweb", "httpx") or "fingerprint" in f.get("title", "").lower():
                det = f.get("detail", "")
                if ":" in det:
                    det = det.split(":", 1)[1]
                techs += [t.strip() for t in det.replace(";", ",").split(",") if t.strip()]
        if techs:
            try:
                graph.add_technology(str(target), sorted(set(techs))[:40])
            except Exception:
                pass

    if verbose:
        tools_run = [r.tool for r in results if r.ok]
        refused = [f"{r.tool}({r.error})" for r in results if r.refused]
        missing = [r.tool for r in results if not r.installed]
        print(f"[pro] ran: {', '.join(tools_run) or 'none'}")
        if refused:
            print(f"[pro] held/refused: {', '.join(refused)}")
        if missing:
            print(f"[pro] not installed: {', '.join(missing)}")
        print(f"[pro] {len([s for s in summary if s[3]])} verified finding(s), "
              f"{len(notes)} informational surface item(s)")
    return summary, notes

