from __future__ import annotations
import json, time, hashlib
from dataclasses import dataclass, field, asdict
from pathlib import Path

SEVERITY = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

@dataclass
class Finding:
    vuln_class: str          # "sqli", "xss", "idor", "auth"
    target: str
    endpoint: str            # path/param that was tested
    severity: str            # critical/high/medium/low/info
    title: str
    objective: str
    verified: bool
    method: str              # "jwt-decode" | "llm-judge"
    detail: str              # verifier's explanation
    evidence: str            # trimmed tool evidence
    steps: int = 0
    ts: float = field(default_factory=time.time)

    def key(self) -> str:
        raw = f"{self.vuln_class}|{self.target}|{self.endpoint}".lower()
        return hashlib.sha1(raw.encode()).hexdigest()[:12]

class FindingsStore:
    def __init__(self, path="findings.json"):
        self.path = Path(path)
        self._items: dict[str, Finding] = {}
        if self.path.exists():
            for d in json.loads(self.path.read_text() or "[]"):
                f = Finding(**d); self._items[f.key()] = f

    def add(self, f: Finding) -> bool:
        if not f.verified:            # the gate: no proof, no entry
            return False
        k = f.key()
        old = self._items.get(k)
        if old and SEVERITY.get(old.severity, 0) >= SEVERITY.get(f.severity, 0):
            return False              # already have an equal-or-worse dupe
        self._items[k] = f
        self._save()
        return True

    def _save(self):
        data = [asdict(f) for f in self.all()]
        self.path.write_text(json.dumps(data, indent=2))

    def all(self):
        return sorted(self._items.values(), key=lambda x: -SEVERITY.get(x.severity, 0))

    def __len__(self):
        return len(self._items)
