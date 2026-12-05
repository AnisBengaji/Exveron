"""Attack-surface knowledge graph in Neo4j. Recon writes the surface; the
orchestrator writes verified findings. A queryable, persistent, visual model of
the target (RedAmon-style). Non-fatal: if Neo4j is down, the pipeline runs on."""
from __future__ import annotations
import os

try:
    from neo4j import GraphDatabase
except Exception:
    GraphDatabase = None

_URI = os.environ.get("NEO4J_URI", "bolt://localhost:7687")
_USER = os.environ.get("NEO4J_USER", "neo4j")
_PASS = os.environ.get("NEO4J_PASS", "redamon123")


class SurfaceGraph:
    def __init__(self, uri=_URI, user=_USER, password=_PASS, verbose=True):
        self.ok = False
        self._drv = None
        if GraphDatabase is None:
            if verbose: print("[graph] neo4j driver not installed; skipping graph")
            return
        try:
            self._drv = GraphDatabase.driver(uri, auth=(user, password))
            self._drv.verify_connectivity()
            self._setup()
            self.ok = True
            if verbose: print(f"[graph] connected to Neo4j at {uri}")
        except Exception as e:
            if verbose: print(f"[graph] Neo4j unavailable ({type(e).__name__}); skipping")

    def _setup(self):
        with self._drv.session() as s:
            s.run("CREATE CONSTRAINT target_host IF NOT EXISTS "
                  "FOR (t:Target) REQUIRE t.host IS UNIQUE")
            s.run("CREATE CONSTRAINT endpoint_key IF NOT EXISTS "
                  "FOR (e:Endpoint) REQUIRE e.key IS UNIQUE")
            s.run("CREATE CONSTRAINT finding_id IF NOT EXISTS "
                  "FOR (f:Finding) REQUIRE f.id IS UNIQUE")

    def add_surface(self, target, surface):
        if not self.ok:
            return
        base = surface.base
        rows = [{"key": f"{base}|{e.method}|{e.path}", "method": e.method,
                 "path": e.path, "status": e.status, "is_auth": e.is_auth,
                 "id_in_path": e.id_in_path, "params": e.params}
                for e in surface.endpoints]
        with self._drv.session() as s:
            s.run("MERGE (t:Target {host:$host}) SET t.base=$base", host=target, base=base)
            s.run("""
                UNWIND $rows AS r
                MERGE (e:Endpoint {key:r.key})
                  SET e.method=r.method, e.path=r.path, e.status=r.status,
                      e.is_auth=r.is_auth, e.id_in_path=r.id_in_path
                WITH e, r
                MATCH (t:Target {host:$host})
                MERGE (t)-[:EXPOSES]->(e)
                WITH e, r
                UNWIND r.params AS pname
                MERGE (p:Param {name:pname})
                MERGE (e)-[:HAS_PARAM]->(p)
            """, rows=rows, host=target)

    def add_finding(self, target, f):
        if not self.ok:
            return
        with self._drv.session() as s:
            s.run("""
                MERGE (fi:Finding {id:$id})
                  SET fi.vuln_class=$vc, fi.severity=$sev, fi.endpoint=$ep,
                      fi.method=$method, fi.title=$title, fi.verified=true
                WITH fi
                MATCH (t:Target {host:$host})
                MERGE (t)-[:HAS_FINDING]->(fi)
            """, id=f"{f['vuln_class']}|{f['endpoint']}", vc=f["vuln_class"],
                 sev=f["severity"], ep=f["endpoint"], method=f.get("method", ""),
                 title=f.get("title", ""), host=target)

    def close(self):
        if self._drv:
            self._drv.close()
