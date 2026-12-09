<div align="center">

<img src="docs/ui-welcome.png" alt="Exveron" width="620" />

# Exveron

**An autonomous red-team agent for web & API targets — that stays on a leash.**

</div>

Give Exveron a target and a goal. It maps the site, figures out which attacks are
worth trying, runs them with real tools, and — this is the important part — **proves
each bug is real before it reports it.** It can only ever touch targets you've
allowed; that limit is enforced in the code, not just asked for in a prompt.

The idea behind it is simple: an AI pentester is useful not because it hacks on its
own, but because it cuts down the time between *noticing something* and *knowing what
to try next*. You keep the judgment and the scope; it does the grinding. Most tools
in this space either just suggest commands or confidently invent vulnerabilities that
aren't there — Exveron's whole point is to not do the second one.

It handles the common web/API bugs: SQLi login bypass, SQL injection, XSS, IDOR,
BOLA, command injection, path traversal, SSTI, sensitive-data exposure, and mass
assignment.

## How it works

Every run is the same loop. The part that *finds* a bug is always a bit too eager, so
a **separate validator** has to re-prove it independently. No proof, no report.

```mermaid
flowchart LR
    A([Target + goal]) --> B[Recon<br/>map the site]
    B --> C[Plan<br/>what to try, where]
    C --> D[Attack<br/>payloads + real tools]
    D --> E{Proven?}
    E -- yes --> F[Keep it<br/>OWASP · CWE · CVSS]
    E -- no --> G[Throw it away]
    F --> H([Report])

    classDef ok fill:#dcfce7,stroke:#16a34a,color:#064e3b;
    classDef no fill:#fee2e2,stroke:#dc2626,color:#7f1d1d;
    class F,H ok;
    class G no;
```

Under the hood it's four parts: the agent that runs the assessment, a knowledge base
it can look techniques up in (RAG), the exploitation tools, and the models.

![Architecture](docs/architecture.png)

## The web UI

One chat box, two jobs. Ask it a security question and it answers from its knowledge
base with sources. Or just say `pentest http://juice.acme.lab:3000` and watch the
whole assessment happen live — recon, plan, each check passing or failing, the
verified findings, and a report you can download. If the target isn't in scope, it
politely refuses.

![Live assessment](docs/ui-assessment.png)

## Getting started

You'll need Python 3.10+ and [Ollama](https://ollama.com) for the local model
(or an `Api key`)

```bash
# install
pip install -r requirements.txt fastapi uvicorn chromadb
ollama pull qwen3:8b
ollama pull nomic-embed-text

# build the knowledge base
python scripts/fetch_sources.py --source all
python rag_cli.py index docs --store chroma --embedder ollama --embed-model nomic-embed-text

# run it
uvicorn rag_server:app --host 0.0.0.0 --port 8000
# open http://localhost:8000
```

Prefer the command line?

```bash
python agent_run.py --base http://localhost:3000 --reason   # full assessment
python agent_run.py -h                                      # all the options
```

Scope and models are set with env vars (`EXVERON_HOSTS`, `EXVERON_CIDRS`,
`CHAT_MODEL`, …). The web UI is pre-built in `webapp/`; to change its look, edit the
React source in `exveron-ui/` and run `npm run build`.

## A word on safety

Exveron runs real exploits. Only point it at machines you own and are allowed to
test, ideally on an isolated network with no path to anything real. The scope guard
blocks out-of-bounds targets in code
