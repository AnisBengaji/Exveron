#!/usr/bin/env python3
"""Generate a structured penetration-test report from findings notes, grounded
in the knowledge base. Reuses the hybrid + rerank retrieval pipeline.

  python report.py --findings findings.txt --title "Acme Web App Pentest"

findings.txt: one finding per block, blocks separated by a blank line. Each
block is your engagement note, e.g.:

  SQL injection in the login form, username parameter. ' OR '1'='1 returned an
  admin session. Confirmed on https://target/login.

The tester note supplies the engagement-specific evidence; the knowledge base
supplies the standard description, impact, and remediation.
"""
import argparse
import datetime
import re
from pathlib import Path

from llm import LLM
from rag.embed import Embedder
from rag.hybrid import hybrid_search
from rag.rerank import llm_rerank
from rag.store import open_store

SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}

FINDING_SYSTEM = (
    "You are a penetration tester writing ONE finding for an AUTHORIZED "
    "engagement report. Use ONLY: (a) the tester's note for engagement-specific "
    "details (location, evidence, what was observed), and (b) the knowledge-base "
    "context for the standard description, impact, and remediation. Do not invent "
    "evidence, endpoints, or results beyond the tester's note. Output EXACTLY this "
    "Markdown structure and nothing else:\n"
    "### <concise finding title>\n"
    "**Severity:** <Critical|High|Medium|Low|Info>\n\n"
    "**Description** - what the vulnerability is.\n\n"
    "**Affected / Evidence** - the specific location and what the tester observed.\n\n"
    "**Impact** - what an attacker gains.\n\n"
    "**Reproduction** - concrete steps / payload.\n\n"
    "**Remediation** - how to fix it.\n\n"
    "Cite knowledge-base sources inline as [n]. Be concise and technical."
)


def retrieve(store, embedder, llm, query, k, pool):
    cands = hybrid_search(store, embedder, query, k=pool)
    if not cands:
        return []
    return llm_rerank(llm, query, cands, k)


def _clean(text: str) -> str:
    return re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()


def parse_severity(section: str) -> str:
    m = re.search(r"\*\*Severity:\*\*\s*\**\s*(Critical|High|Medium|Low|Info)",
                  section, re.I)
    return m.group(1).capitalize() if m else "Info"


def parse_title(section: str, fallback: str) -> str:
    m = re.search(r"^###\s+(.+)$", section, re.M)
    return m.group(1).strip() if m else fallback


def write_finding(llm, store, embedder, note, k, pool):
    hits = retrieve(store, embedder, llm, note, k, pool)
    context = "\n\n".join(f"[{i}] (from {h.citation})\n{h.text}"
                          for i, h in enumerate(hits, 1))
    msgs = [{"role": "system", "content": FINDING_SYSTEM},
            {"role": "user", "content":
             f"Tester's note:\n{note}\n\nKnowledge-base context:\n{context}\n\n"
             f"Write the finding section."}]
    section = _clean(llm.complete(msgs)[0])
    sources = "; ".join(f"[{i}] {h.citation}" for i, h in enumerate(hits, 1))
    return {"section": section, "severity": parse_severity(section),
            "title": parse_title(section, note[:60]), "sources": sources}


def exec_summary(llm, findings) -> str:
    listing = "\n".join(f"- {f['title']} ({f['severity']})" for f in findings)
    msgs = [{"role": "system", "content":
             "Write a 2-3 sentence executive summary for a penetration-test "
             "report from the findings list. Neutral, professional, no headers."},
            {"role": "user", "content": f"/no_think\nFindings:\n{listing}\n\nSummary:"}]
    return _clean(llm.complete(msgs)[0])


def build_report(title, summary, findings) -> str:
    date = datetime.date.today().isoformat()
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    sev_line = ", ".join(f"{counts[s]} {s}" for s in
                         sorted(counts, key=lambda s: SEV_ORDER.get(s, 4)))

    lines = [f"# {title}", f"*Generated {date} - AI-assisted draft for an "
             f"authorized engagement. Verify all findings before delivery.*", "",
             "## Executive Summary", summary or "_(none)_",
             "", f"**Findings:** {len(findings)} ({sev_line})", "",
             "## Findings Overview", "", "| # | Finding | Severity |",
             "| --- | --- | --- |"]
    for i, f in enumerate(findings, 1):
        lines.append(f"| {i} | {f['title']} | {f['severity']} |")
    lines += ["", "## Detailed Findings", ""]
    for f in findings:
        lines.append(f["section"])
        lines.append("")
        lines.append(f"**Sources:** {f['sources']}")
        lines.append("")
        lines.append("---")
        lines.append("")
    return "\n".join(lines)


def load_findings(path: str) -> list[str]:
    raw = Path(path).read_text(encoding="utf-8")
    return [b.strip() for b in re.split(r"\n\s*\n", raw) if b.strip()]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--findings", required=True)
    ap.add_argument("--title", default="Penetration Test Report")
    ap.add_argument("--out", default=None)
    ap.add_argument("--embedder", default="ollama")
    ap.add_argument("--embed-model", default="nomic-embed-text")
    ap.add_argument("--store", default="chroma", choices=["local", "chroma"])
    ap.add_argument("--index-path", default="rag_index.json")
    ap.add_argument("--backend", default="ollama")
    ap.add_argument("--model", default="qwen3:8b")
    ap.add_argument("-k", type=int, default=6)
    ap.add_argument("--pool", type=int, default=15)
    args = ap.parse_args()

    embedder = Embedder(backend=args.embedder, model=args.embed_model)
    store_kw = {"path": args.index_path} if args.store == "local" else {}
    store = open_store(args.store, **store_kw)
    llm = LLM(backend=args.backend, model=args.model)

    notes = load_findings(args.findings)
    print(f"generating report for {len(notes)} finding(s)...\n")
    findings = []
    for i, note in enumerate(notes, 1):
        print(f"  [{i}/{len(notes)}] {note[:60]}...", flush=True)
        findings.append(write_finding(llm, store, embedder, note, args.k, args.pool))
    findings.sort(key=lambda f: SEV_ORDER.get(f["severity"], 4))
    summary = exec_summary(llm, findings)

    out = args.out or f"report_{datetime.date.today().isoformat()}.md"
    Path(out).write_text(build_report(args.title, summary, findings), encoding="utf-8")
    print(f"\nreport written -> {out}")


if __name__ == "__main__":
    main()