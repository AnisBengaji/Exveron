import json, time, sys
from pathlib import Path

SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

def build(findings_path="findings.json", out="assessment.md", target="target"):
    items = json.loads(Path(findings_path).read_text() or "[]")
    items.sort(key=lambda d: -SEV_ORDER.get(d.get("severity", "info"), 0))
    counts = {}
    for d in items:
        counts[d["severity"]] = counts.get(d["severity"], 0) + 1

    L = [f"# Security Assessment — {target}",
         f"_Generated {time.strftime('%Y-%m-%d %H:%M')} · every finding below was independently verified._",
         "", "## Summary", "",
         f"**{len(items)} verified finding(s).** " +
         ", ".join(f"{counts[s]} {s}" for s in ['critical','high','medium','low','info'] if s in counts),
         "", "| # | Severity | Class | Endpoint | Verified by |",
         "|---|----------|-------|----------|-------------|"]
    for i, d in enumerate(items, 1):
        L.append(f"| {i} | {d['severity'].upper()} | {d['vuln_class']} | `{d['endpoint']}` | {d['method']} |")
    L += ["", "## Findings", ""]
    for i, d in enumerate(items, 1):
        L += [f"### {i}. {d['title']}  _(/{d['severity'].upper()}/)_",
              f"- **Class:** {d['vuln_class']}",
              f"- **Endpoint:** `{d['endpoint']}`",
              f"- **Objective:** {d['objective']}",
              f"- **Verification ({d['method']}):** {d['detail']}",
              f"- **Steps to compromise:** {d.get('steps','?')}",
              "", "**Evidence**", "```", d["evidence"].strip()[:2000], "```", ""]
    if not items:
        L += ["_No findings could be independently verified. "
              "The agent may have claimed results, but none passed the validator._", ""]
    Path(out).write_text("\n".join(L))
    print(f"wrote {out} ({len(items)} findings)")

if __name__ == "__main__":
    build(sys.argv[1] if len(sys.argv) > 1 else "findings.json",
          sys.argv[2] if len(sys.argv) > 2 else "assessment.md",
          sys.argv[3] if len(sys.argv) > 3 else "juice.acme.lab")
