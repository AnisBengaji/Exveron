#!/usr/bin/env python3
"""Run the red-team agent against a target.

Modes:
  single objective   --objective "..."   -> one agent run + validation
  full assessment     (no --objective)    -> recon -> planner -> orchestrator,
                                             stores only verified findings, writes report
  --static                                -> use the hardcoded methodology instead of recon

Every claimed success is independently re-proven by the Validator ("no exploit, no report").
"""
import argparse

from llm import LLM
from rag.embed import Embedder
from rag.hybrid import hybrid_search
from rag.rerank import llm_rerank
from rag.store import open_store

from agent import loop
from agent.scope import Scope
from agent.tools import (ToolRegistry, make_knowledge_tool, make_recon_tool,
                         make_http_tool, make_sqlmap_tool, make_nuclei_tool)
from agent.validator import validate
from agent.orchestrator import run_assessment


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--objective", help="single-objective mode; omit to run the full assessment")
    ap.add_argument("--target", default="juice.acme.lab")
    ap.add_argument("--backend", default="ollama")
    ap.add_argument("--model", default="qwen3:8b")
    ap.add_argument("--embed-model", default="nomic-embed-text")
    ap.add_argument("--store", default="chroma", choices=["local", "chroma"])
    ap.add_argument("--max-steps", type=int, default=20)
    ap.add_argument("--role", default="admin")
    ap.add_argument("--report", default="assessment.md")
    ap.add_argument("--static", action="store_true",
                    help="use the hardcoded methodology instead of recon+planner")
    ap.add_argument("--max-plan", type=int, default=12)
    ap.add_argument("--cidr", action="append")
    ap.add_argument("--host", action="append")
    args = ap.parse_args()

    llm = LLM(backend=args.backend, model=args.model)
    embedder = Embedder(backend="ollama", model=args.embed_model)
    store = open_store(args.store)

    def retrieve(query, k):
        cands = hybrid_search(store, embedder, query, k=15)
        hits = llm_rerank(llm, query, cands, k)
        return [(h.citation, h.text) for h in hits]

    scope = Scope(cidrs=args.cidr or ["172.30.0.0/24", "127.0.0.1/32", "::1/128"],
                  hosts=args.host or ["juice.acme.lab", "localhost"],
                  budgets={"max_steps": args.max_steps})
    reg = ToolRegistry(scope)
    reg.register(make_knowledge_tool(retrieve))
    reg.register(make_recon_tool())
    reg.register(make_http_tool())
    reg.register(make_sqlmap_tool())
    reg.register(make_nuclei_tool())

    # ---- single-objective mode (unchanged behaviour) ----------------------
    if args.objective:
        log = loop.run(args.objective, args.target, scope, reg, llm)
        v = validate(log, llm, want_role=args.role)
        log["verified"] = v
        print(f"\nclaimed success={log['success']}  stop={log['stop']}  steps={log['steps']}")
        print(f"VALIDATOR: verified={v['verified']}  ({v['method']})  -  {v['reason']}")
        if log["success"] and not v["verified"]:
            print("  -> UNVERIFIED claim: not recorded (no exploit, no report).")
        return

    # ---- full assessment mode ---------------------------------------------
    from agent.graph import SurfaceGraph
    graph = SurfaceGraph()                       # non-fatal if Neo4j is down

    if args.static:
        from agent.methodology import JUICE_SHOP
        plan = JUICE_SHOP
    else:
        from agent.recon import recon
        from agent.planner import plan_from_surface
        surface = recon(args.target, scope)
        graph.add_surface(args.target, surface)  # persist the attack surface
        plan = plan_from_surface(surface, max_steps=args.max_plan)
        print(f"\n[planner] generated {len(plan)} objective(s):")
        for s in plan:
            print(f"  - {s['vuln_class']:5} {s['endpoint']}")

    findings, summary = run_assessment(args.target, scope, reg, llm, plan,
                                       store_path="findings.json", graph=graph)
    graph.close()

    from assessment_report import build
    build("findings.json", args.report, args.target)


if __name__ == "__main__":
    main()
