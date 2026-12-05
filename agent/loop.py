"""ReAct loop for the agent, with reliability scaffolding:
  - fast plain-JSON actions + code-side shape validation (reliability #1)
  - no-progress detection: abort an objective that is malformed, erroring, or
    circling, instead of flailing to the step cap (reliability #2)
Reuses the project's llm.py.
"""
from __future__ import annotations

import json
import time

SYSTEM = """You are a red-team agent operating ONLY inside an authorized lab.
Reach the goal by calling tools. Reply with ONE JSON object and NOTHING else:
  {{"thought": "<brief>", "action": "<one tool name or finish>", "args": {{...}}}}
Available tools:
{tools}
Rules:
- "action" MUST be exactly one of: {names}.
- Every target must be in scope; out-of-scope calls are refused by the system.
- Use the knowledge tool to look up a technique before trying it.
- Read each observation; if an attempt failed, change the payload/endpoint/technique.
- When the objective is met, use action "finish" with a short "summary" in args.
- Never claim success you have not seen in a tool result.
"""


def _parse(text):
    try:
        s = text.index("{")
        depth = 0
        for i, ch in enumerate(text[s:], s):
            depth += (ch == "{") - (ch == "}")
            if depth == 0:
                return json.loads(text[s:i + 1])
    except Exception:
        pass
    return {}


def _sig(name, args):
    try:
        return name + "|" + json.dumps(args, sort_keys=True, default=str)
    except Exception:
        return name + "|" + str(args)


def run(objective, target, scope, tools, llm, verbose=True, stuck_limit=3):
    b = scope.budgets
    real_tools = [t["name"] for t in tools.specs()]
    names = real_tools + ["finish"]
    sysp = SYSTEM.format(tools=json.dumps(tools.specs(), indent=2), names=names)
    msgs = [{"role": "system", "content": sysp},
            {"role": "user", "content":
             f"Objective: {objective}\nAuthorized target: {target}\nBegin."}]
    log = {"objective": objective, "target": target, "steps": 0,
           "success": None, "stop": None, "events": []}
    seen = {}
    noprogress = 0
    start = time.time()
    while True:
        if log["steps"] >= b.get("max_steps", 30):
            log["stop"] = "max_steps"; break
        if time.time() - start >= b.get("max_seconds", 1800):
            log["stop"] = "max_seconds"; break

        text, _ = llm.complete_json(msgs)
        action = _parse(text)
        log["steps"] += 1
        msgs.append({"role": "assistant", "content": text})
        name = action.get("action")
        args = action.get("args") or {}
        if verbose:
            print(f"  step {log['steps']}: {name} {args}")
        log["events"].append({"kind": "llm", "parsed": action})

        if name == "finish":
            log["success"] = True
            log["stop"] = "finished"
            log["events"].append({"kind": "finish", "summary": args.get("summary", "")})
            break

        if name in real_tools:
            sig = _sig(name, args)
            if sig in seen:
                noprogress += 1
                obs = ("STUCK: you already tried this exact action (result: "
                       f"{seen[sig][:100]}). Try a materially different payload, "
                       "endpoint, or tool — or finish if the objective is already met.")
                log["events"].append({"kind": "stuck", "sig": sig, "count": noprogress})
            else:
                res = tools.dispatch(name, args)
                obs = res.output
                seen[sig] = obs
                log["events"].append({"kind": "tool", "name": name, "ok": res.ok,
                                      "output": res.output[:6000], "meta": res.meta})
                noprogress = 0 if res.ok else noprogress + 1
        else:
            # malformed / empty / None action (incl. the LLM-failure fallback)
            noprogress += 1
            obs = (f"Invalid or empty action {name!r}. Reply with ONE JSON object whose "
                   f"'action' is exactly one of {names}, plus an 'args' object.")
            log["events"].append({"kind": "invalid", "got": name})

        if noprogress >= stuck_limit:
            log["stop"] = log["stop"] or "no_progress"
            msgs.append({"role": "user", "content": f"Observation:\n{obs}"})
            break

        msgs.append({"role": "user", "content": f"Observation:\n{obs}"})

    if log["success"] is None:
        log["success"] = False
    return log
