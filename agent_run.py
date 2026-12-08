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
    ap.add_argument("--reason", action="store_true",
                    help="plan with the LLM recon-interpreter instead of the rule planner")
    ap.add_argument("--creds", help="credentialed login for authed tests, as user:pass "
                    "(generic login; replaces Juice-Shop auto-registration)")
    ap.add_argument("--login-url", help="explicit login endpoint for --creds "
                    "(otherwise common paths are tried)")
    ap.add_argument("--base", help="explicit base URL to assess, e.g. "
                    "http://localhost:5000 (skips recon's port auto-pick)")
    ap.add_argument("--deep", action="store_true",
                    help="enable the slow LLM agent fallback (off by default: "
                    "runs stay fast and deterministic — playbooks + reflect + tools)")
    ap.add_argument("--reason-model",
                    help="model for the reasoning planner only (e.g. qwen3:14b); "
                    "defaults to --model")
    ap.add_argument("--reason-base",
                    help="Ollama base URL for the reasoning planner only (e.g. a "
                    "Kaggle tunnel); defaults to OLLAMA_BASE. Lets a strong remote "
                    "model plan while the rest runs on the local model.")
    ap.add_argument("--max-plan", type=int, default=12)
    ap.add_argument("--cidr", action="append")
    ap.add_argument("--host", action="append")
    # ---- professional-tool pass (nuclei/dalfox/nikto/...) ------------------
    ap.add_argument("--pro", action="store_true",
                    help="run the professional-tool pass after the playbooks")
    ap.add_argument("--pro-aggressive", action="store_true",
                    help="allow aggressive pro tools (sqlmap/commix/tplmap/hydra)")
    ap.add_argument("--pro-select",
                    help="comma-separated pro tools to run "
                         "(default: whatweb,nuclei,dalfox,nikto,katana)")
    ap.add_argument("--pro-tools", action="store_true",
                    help="print installed/missing pro tools and exit")
    ap.add_argument("--pro-only", action="store_true",
                    help="recon + professional-tool pass only (no playbooks, no LLM)")
    args = ap.parse_args()

    if args.pro_tools:
        from agent import protools
        print(protools.tool_status_text())
        return

    scope = Scope(cidrs=args.cidr or ["172.30.0.0/24", "127.0.0.1/32", "::1/128"],
                  hosts=args.host or ["juice.acme.lab", "localhost"],
                  budgets={"max_steps": args.max_steps})
    pro_select = (tuple(t.strip() for t in args.pro_select.split(",") if t.strip())
                  if args.pro_select else None)

    # per-target findings store so results from different apps never mix in one file
    import re as _re
    _slug = _re.sub(r"[^A-Za-z0-9]+", "_", (args.base or args.target)).strip("_") or "target"
    store_file = f"findings_{_slug}.json"

    # ---- pro-only mode: recon + pro-tool pass, no LLM, no playbooks -------
    if args.pro_only:
        from agent.recon import recon
        from agent.graph import SurfaceGraph
        from agent.findings import FindingsStore
        from agent.protools_integrate import run_pro_pass
        graph = SurfaceGraph()
        surface = recon(args.target, scope, base=args.base)
        graph.add_surface(args.target, surface)
        base = args.base or getattr(surface, "base", None) or f"http://{args.target}:3000"
        store = FindingsStore(store_file)
        run_pro_pass(args.target, scope, base, store, graph=graph,
                     select=pro_select, allow_aggressive=args.pro_aggressive)
        graph.close()
        from agent.report import build
        build(store_file, args.report, args.target)
        return

    llm = LLM(backend=args.backend, model=args.model)
    # dedicated planner LLM (optionally a stronger remote model); defaults to llm
    reason_llm = llm
    if args.reason_model or args.reason_base:
        reason_llm = LLM(backend=args.backend,
                         model=args.reason_model or args.model,
                         base=args.reason_base)
    embedder = Embedder(backend="ollama", model=args.embed_model)
    store = open_store(args.store)

    def retrieve(query, k):
        cands = hybrid_search(store, embedder, query, k=15)
        hits = llm_rerank(llm, query, cands, k)
        return [(h.citation, h.text) for h in hits]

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
        surface = recon(args.target, scope, base=args.base)
        graph.add_surface(args.target, surface)  # persist the attack surface
        if args.reason:
            from agent.reason_planner import reason_plan
            where = args.reason_base or "local"
            print(f"\n[planner] reasoning a plan from the surface… "
                  f"(model={args.reason_model or args.model} @ {where})")
            plan = reason_plan(surface, reason_llm, max_steps=args.max_plan)
        else:
            from agent.planner import plan_from_surface
            plan = plan_from_surface(surface, max_steps=args.max_plan)
            print(f"\n[planner] generated {len(plan)} objective(s):")
            for s in plan:
                print(f"  - {s['vuln_class']:5} {s['endpoint']}")

    findings, summary = run_assessment(args.target, scope, reg, llm, plan,
                                       store_path=store_file, base=args.base,
                                       graph=graph,
                                       pro=args.pro,
                                       pro_select=pro_select,
                                       pro_allow_aggressive=args.pro_aggressive,
                                       creds=args.creds, login_url=args.login_url,
                                       deep=args.deep)
    graph.close()

    from agent.report import build
    build(store_file, args.report, args.target)


if __name__ == "__main__":
    main()

