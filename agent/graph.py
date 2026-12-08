"""Attack-surface knowledge graph in Neo4j — the agent's world model.

Beyond storing the surface and findings, the graph now records:
  * Finding -[:ON]-> Endpoint -[:HAS_PARAM]-> Param  (where a bug lives)
  * Capability / Identity nodes      (what the agent has gained, e.g. an admin token)
  * Technology nodes                 (fingerprint -> tech-aware tool selection)
  * Test nodes                       (what was planned/tried and why — coverage + memory)
and can be read back for capability-driven chaining and cross-run memory.

Every write is best-effort and guarded: if Neo4j is down or a query errors, the
pipeline runs on (findings still land in the JSON store and the report).
"""
from __future__ import annotations
import os

try:
    from neo4j import GraphDatabase
except Exception:
    GraphDatabase = None

_URI = os.environ.get("NEO4J_URI", "bolt://localhost:7687")
_USER = os.environ.get("NEO4J_USER", "neo4j")
_PASS = os.environ.get("NEO4J_PASS", "redamon123")


def _split_endpoint(label):
    """'GET /rest/basket/1?x=' -> ('GET', '/rest/basket/1'). Tolerates a bare
    path or a full URL."""
    s = (label or "").strip()
    method = "GET"
    parts = s.split(" ", 1)
    if len(parts) == 2 and parts[0].isalpha() and parts[0].isupper():
        method, s = parts[0], parts[1]
    s = s.split("?", 1)[0].strip()
    if "://" in s:
        from urllib.parse import urlparse
        s = urlparse(s).path or s
    return method, s


class SurfaceGraph:
    def __init__(self, uri=_URI, user=_USER, password=_PASS, verbose=True):
        self.ok = False
        self._drv = None
        if GraphDatabase is None:
            if verbose:
                print("[graph] neo4j driver not installed; skipping graph")
            return
        try:
            self._drv = GraphDatabase.driver(uri, auth=(user, password))
            self._drv.verify_connectivity()
            self._setup()
            self.ok = True
            if verbose:
                print(f"[graph] connected to Neo4j at {uri}")
        except Exception as e:
            if verbose:
                print(f"[graph] Neo4j unavailable ({type(e).__name__}); skipping")

    def _run(self, cypher, **params):
        """Guarded write/read. Returns a list of records (possibly empty)."""
        if not self.ok:
            return []
        try:
            with self._drv.session() as s:
                return list(s.run(cypher, **params))
        except Exception as e:
            print(f"[graph] query skipped ({type(e).__name__}: {e})")
            return []

    def _setup(self):
        with self._drv.session() as s:
            s.run("CREATE CONSTRAINT target_host IF NOT EXISTS "
                  "FOR (t:Target) REQUIRE t.host IS UNIQUE")
            s.run("CREATE CONSTRAINT endpoint_key IF NOT EXISTS "
                  "FOR (e:Endpoint) REQUIRE e.key IS UNIQUE")
            s.run("CREATE CONSTRAINT finding_id IF NOT EXISTS "
                  "FOR (f:Finding) REQUIRE f.id IS UNIQUE")

    # ---- surface -----------------------------------------------------------
    def add_surface(self, target, surface):
        if not self.ok:
            return
        base = surface.base
        rows = [{"key": f"{base}|{e.method}|{e.path}", "method": e.method,
                 "path": e.path, "status": e.status, "is_auth": e.is_auth,
                 "id_in_path": e.id_in_path, "params": e.params}
                for e in surface.endpoints]
        self._run("MERGE (t:Target {host:$host}) SET t.base=$base", host=target, base=base)
        self._run("""
            UNWIND $rows AS r
            MERGE (e:Endpoint {key:r.key})
              SET e.method=r.method, e.path=r.path, e.status=r.status,
                  e.is_auth=r.is_auth, e.id_in_path=r.id_in_path, e.base=$base
            WITH e, r
            MATCH (t:Target {host:$host})
            MERGE (t)-[:EXPOSES]->(e)
            WITH e, r
            UNWIND r.params AS pname
            MERGE (p:Param {name:pname})
            MERGE (e)-[:HAS_PARAM]->(p)
        """, rows=rows, host=target, base=base)

    # ---- findings ----------------------------------------------------------
    def add_finding(self, target, f):
        if not self.ok:
            return
        self._run("""
            MERGE (fi:Finding {id:$id})
              SET fi.vuln_class=$vc, fi.severity=$sev, fi.endpoint=$ep,
                  fi.method=$method, fi.title=$title, fi.verified=true
            WITH fi
            MATCH (t:Target {host:$host})
            MERGE (t)-[:HAS_FINDING]->(fi)
        """, id=f"{f['vuln_class']}|{f['endpoint']}", vc=f["vuln_class"],
             sev=f.get("severity", "medium"), ep=f["endpoint"],
             method=f.get("method", ""), title=f.get("title", ""), host=target)
        # best-effort: attach the finding to the endpoint it lives on
        method, path = _split_endpoint(f["endpoint"])
        self._run("""
            MATCH (fi:Finding {id:$id})
            MATCH (t:Target {host:$host})-[:EXPOSES]->(e:Endpoint {path:$path})
            MERGE (fi)-[:ON]->(e)
        """, id=f"{f['vuln_class']}|{f['endpoint']}", host=target, path=path)

    # ---- capabilities / identities (what the agent gained) -----------------
    def add_capability(self, target, cap_type, detail="", identity=None, from_finding=None):
        """Record a capability the agent obtained (e.g. 'admin-token'), optionally
        the identity holding it and the finding that granted it."""
        if not self.ok:
            return
        self._run("""
            MATCH (t:Target {host:$host})
            MERGE (c:Capability {target:$host, type:$type})
              SET c.detail=$detail
            MERGE (t)-[:GRANTS]->(c)
        """, host=target, type=cap_type, detail=detail)
        if identity:
            self._run("""
                MERGE (i:Identity {target:$host, uid:$uid})
                  SET i.role=$role
                WITH i
                MATCH (c:Capability {target:$host, type:$type})
                MERGE (i)-[:HOLDS]->(c)
            """, host=target, uid=str(identity.get("uid", "")),
                 role=identity.get("role", ""), type=cap_type)
        if from_finding:
            self._run("""
                MATCH (fi:Finding {id:$fid})
                MATCH (c:Capability {target:$host, type:$type})
                MERGE (fi)-[:ENABLED]->(c)
            """, fid=from_finding, host=target, type=cap_type)

    def capabilities(self, target):
        return [{"type": r["type"], "detail": r["detail"]} for r in self._run(
            "MATCH (t:Target {host:$host})-[:GRANTS]->(c:Capability) "
            "RETURN c.type AS type, c.detail AS detail", host=target)]

    # ---- technologies (fingerprint -> tool/template targeting) -------------
    def add_technology(self, target, techs):
        if not self.ok or not techs:
            return
        self._run("""
            MATCH (t:Target {host:$host})
            UNWIND $techs AS name
            MERGE (tech:Technology {name:name})
            MERGE (t)-[:RUNS]->(tech)
        """, host=target, techs=[str(x) for x in techs])

    def technologies(self, target):
        return [r["name"] for r in self._run(
            "MATCH (t:Target {host:$host})-[:RUNS]->(x:Technology) RETURN x.name AS name",
            host=target)]

    # ---- tests / hypotheses (coverage + memory) ----------------------------
    def add_tests(self, target, plan):
        """Persist the reasoned plan: what we intend to test and why."""
        if not self.ok:
            return
        rows = [{"vc": s["vuln_class"], "ep": s["endpoint"],
                 "rationale": s.get("rationale", ""), "sev": s.get("severity", "")}
                for s in plan]
        self._run("""
            MATCH (t:Target {host:$host})
            UNWIND $rows AS r
            MERGE (te:Test {target:$host, vuln_class:r.vc, endpoint:r.ep})
              SET te.rationale=r.rationale, te.severity=r.sev,
                  te.status=coalesce(te.status,'planned')
            MERGE (t)-[:PLANS]->(te)
        """, host=target, rows=rows)

    def mark_test(self, target, vuln_class, endpoint, verified):
        if not self.ok:
            return
        self._run("""
            MATCH (te:Test {target:$host, vuln_class:$vc, endpoint:$ep})
            SET te.status = CASE WHEN $verified THEN 'verified' ELSE 'failed' END
        """, host=target, vc=vuln_class, ep=endpoint, verified=bool(verified))

    def prior_state(self, target):
        """Cross-run memory: prior verified findings and already-tested items."""
        findings = [{"vuln_class": r["vc"], "endpoint": r["ep"], "severity": r["sev"]}
                    for r in self._run(
            "MATCH (t:Target {host:$host})-[:HAS_FINDING]->(f:Finding) "
            "RETURN f.vuln_class AS vc, f.endpoint AS ep, f.severity AS sev", host=target)]
        tested = [{"vuln_class": r["vc"], "endpoint": r["ep"], "status": r["st"]}
                  for r in self._run(
            "MATCH (t:Target {host:$host})-[:PLANS]->(te:Test) "
            "RETURN te.vuln_class AS vc, te.endpoint AS ep, te.status AS st", host=target)]
        return {"findings": findings, "tested": tested}

    # ---- reads for chaining ------------------------------------------------
    def endpoints(self, target, id_in_path=None):
        if not self.ok:
            return []
        cy = "MATCH (t:Target {host:$host})-[:EXPOSES]->(e:Endpoint)"
        if id_in_path is True:
            cy += " WHERE e.id_in_path = true"
        cy += " RETURN e.method AS method, e.path AS path ORDER BY e.path"
        return [{"method": r["method"], "path": r["path"]} for r in self._run(cy, host=target)]

    def chain_targets(self, target):
        """Capability-driven post-exploitation surface: with a token in hand,
        every authed or id-bearing endpoint becomes worth re-testing."""
        if not self.ok:
            return []
        return [{"method": r["method"], "path": r["path"], "id_in_path": r["idp"]}
                for r in self._run("""
            MATCH (t:Target {host:$host})-[:EXPOSES]->(e:Endpoint)
            WHERE e.is_auth = true OR e.id_in_path = true
            RETURN e.method AS method, e.path AS path, e.id_in_path AS idp
            ORDER BY e.path
        """, host=target)]

    def close(self):
        if self._drv:
            self._drv.close()

