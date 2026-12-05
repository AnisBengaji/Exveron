"""Faithfulness check: after an answer is generated, verify each prose claim is
actually supported by the retrieved context. The RAG twin of "no exploit, no
report" — it catches hallucinations the grounding prompt alone misses.

The judge is asked for just the UNSUPPORTED claim numbers (or NONE), which small
models produce far more reliably than a per-claim verdict list.
"""
from __future__ import annotations

import re

_CODE = re.compile(r"```.*?```", re.DOTALL)
_LEAD_MD = re.compile(r"^[#>\-\*\d\.\)\s]+")
_LEAD_LABEL = re.compile(r"^\*\*.*?\*\*\s*[-\u2013\u2014:]?\s*")


def split_claims(answer: str, min_len: int = 25) -> list[str]:
    """Prose sentences worth checking — code blocks and bare labels removed."""
    text = _CODE.sub(" ", answer)
    claims: list[str] = []
    for line in text.split("\n"):
        line = line.strip()
        prev = None
        while line != prev:                      # strip **Label** and bullets, repeatedly
            prev = line
            line = _LEAD_LABEL.sub("", line)
            line = _LEAD_MD.sub("", line)
        for s in re.split(r"(?<=[.!?])\s+", line):
            s = s.strip().strip("*").strip()
            if len(s) >= min_len and not s.endswith(":"):   # drop lead-ins to code/lists
                claims.append(s)
    return claims


def check_faithfulness(llm, context: str, answer: str, max_claims: int = 12) -> dict:
    claims = split_claims(answer)[:max_claims]
    if not claims:
        return {"score": None, "supported": 0, "total": 0, "unsupported": []}
    listing = "\n".join(f"{i}. {c}" for i, c in enumerate(claims, 1))
    msgs = [
        {"role": "system", "content":
         "You are a strict fact-checker. Given CONTEXT and numbered CLAIMS, find "
         "which claims are NOT fully supported by the context. Output ONLY the "
         "numbers of the unsupported claims, comma-separated (e.g. '2, 5'). If "
         "every claim is supported, output exactly: NONE"},
        {"role": "user", "content":
         f"/no_think\nContext:\n{context}\n\nClaims:\n{listing}\n\n"
         f"Unsupported claim numbers:"},
    ]
    out = re.sub(r"<think>.*?</think>", "", llm.complete(msgs)[0], flags=re.DOTALL).strip()

    total = len(claims)
    if not out:                                           # judge returned nothing
        return {"score": None, "supported": 0, "total": total, "unsupported": []}
    if re.search(r"\bNONE\b", out, re.I) and not re.search(r"\d", out):
        nums: list[int] = []
    else:
        nums = sorted({int(n) for n in re.findall(r"\d+", out) if 1 <= int(n) <= total})
    unsupported = [claims[n - 1] for n in nums]
    return {"score": (total - len(unsupported)) / total,
            "supported": total - len(unsupported), "total": total,
            "unsupported": unsupported}