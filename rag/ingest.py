"""Document ingestion — files into raw text + metadata."""
from __future__ import annotations

import sys
from dataclasses import dataclass
from pathlib import Path

SUPPORTED = {".txt", ".md", ".markdown", ".pdf"}


@dataclass
class Document:
    text: str
    source: str
    page: int | None = None


def _warn(msg: str) -> None:
    print(f"[ingest] skip: {msg}", file=sys.stderr)


def load_file(path: Path) -> list[Document]:
    ext = path.suffix.lower()
    if ext in (".txt", ".md", ".markdown"):
        text = path.read_text(encoding="utf-8", errors="replace").strip()
        if not text:
            _warn(f"{path.name} is empty")
            return []
        return [Document(text=text, source=path.name)]
    if ext == ".pdf":
        return _load_pdf(path)
    _warn(f"{path.name}: unsupported type {ext}")
    return []


def _load_pdf(path: Path) -> list[Document]:
    try:
        from pypdf import PdfReader
    except ImportError:
        _warn(f"{path.name}: install pypdf to ingest PDFs (pip install pypdf)")
        return []
    docs: list[Document] = []
    for i, page in enumerate(PdfReader(str(path)).pages, start=1):
        text = (page.extract_text() or "").strip()
        if text:
            docs.append(Document(text=text, source=path.name, page=i))
    if not docs:
        _warn(f"{path.name}: no extractable text (scanned PDF? needs OCR)")
    return docs


def load_folder(folder: str | Path) -> list[Document]:
    docs: list[Document] = []
    seen: set[int] = set()
    for p in sorted(Path(folder).rglob("*")):
        if p.is_file() and p.suffix.lower() in SUPPORTED:
            for d in load_file(p):
                key = hash(d.text)
                if key in seen:
                    _warn(f"{p.name}: duplicate content, skipped")
                    continue
                seen.add(key)
                docs.append(d)
    return docs