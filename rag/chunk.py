"""Structure-aware chunking for Markdown.

Splits on real heading boundaries so each chunk is a coherent section, carries
the heading breadcrumb (e.g. "SQL Injection > WAF Bypass") as context, and only
windows WITHIN a section that is too large — section edges stay clean. Code
fences are tracked so a shell `# comment` is never mistaken for a heading.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from rag.ingest import Document

_HEADING = re.compile(r"^(#{1,6})\s+(.+?)\s*#*$")


@dataclass
class Chunk:
    text: str
    source: str
    page: int | None
    heading: str | None
    index: int

    def citation(self) -> str:
        loc = self.source
        if self.page is not None:
            loc += f" p.{self.page}"
        if self.heading:
            loc += f" \u00a7 {self.heading}"
        return loc


def _split_sections(text: str) -> list[tuple[str | None, str]]:
    """Walk the markdown; return (heading_breadcrumb, section_body) pairs."""
    sections: list[tuple[str | None, str]] = []
    stack: list[tuple[int, str]] = []        # (level, title)
    buf: list[str] = []
    in_fence = False

    def flush():
        body = "\n".join(buf).strip()
        if body:
            crumb = " > ".join(t for _, t in stack) or None
            sections.append((crumb, body))

    for line in text.split("\n"):
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            buf.append(line)
            continue
        m = None if in_fence else _HEADING.match(line)
        if m:
            flush()
            buf = []
            level, title = len(m.group(1)), m.group(2).strip()
            while stack and stack[-1][0] >= level:
                stack.pop()
            stack.append((level, title))
        else:
            buf.append(line)
    flush()
    return sections


def _window(text: str, size: int, overlap: int) -> list[str]:
    out, start, n = [], 0, len(text)
    while start < n:
        end = min(start + size, n)
        if end < n:
            cut = text.rfind("\n\n", start, end)
            if cut == -1 or cut <= start + size - 250:
                cut = text.rfind("\n", start + size - 250, end)
            if cut > start:
                end = cut
        piece = text[start:end].strip()
        if piece:
            out.append(piece)
        if end >= n:
            break
        start = max(end - overlap, start + 1)
    return out


def chunk_document(doc: Document, size: int = 1200, overlap: int = 150) -> list[Chunk]:
    chunks: list[Chunk] = []
    idx = 0
    for crumb, body in _split_sections(doc.text):
        header = f"[{crumb}]\n" if crumb else ""      # breadcrumb as context
        pieces = [body] if len(body) <= size else _window(body, size, overlap)
        for piece in pieces:
            chunks.append(Chunk(text=header + piece, source=doc.source,
                                page=doc.page, heading=crumb, index=idx))
            idx += 1
    return chunks


def chunk_documents(docs, **kw) -> list[Chunk]:
    out: list[Chunk] = []
    for d in docs:
        out.extend(chunk_document(d, **kw))
    return out