#!/usr/bin/env python3
"""Fetch HackTricks markdown into docs/ to seed the RAG knowledge base.

Default: download the repo as a zip and copy a focused slice of .md files
(web / API / network / privesc) so you don't pull the whole thing.

  python scripts/fetch_hacktricks.py                 # focused slice
  python scripts/fetch_hacktricks.py --all           # every .md (large!)
  python scripts/fetch_hacktricks.py --filter web,sql,jwt
  python scripts/fetch_hacktricks.py --from-dir C:\\path\\to\\hacktricks  # if cloned

License: HackTricks text is CC-BY-SA-4.0 (c) Carlos Polop. Keep attribution;
commercial use needs their permission. This copies docs for personal study.
"""
from __future__ import annotations

import argparse
import io
import sys
import urllib.request
import zipfile
from pathlib import Path

REPO = "HackTricks-wiki/hacktricks"
DEFAULT_FILTER = [
    "pentesting-web", "network-services-pentesting", "linux-hardening",
    "windows-hardening", "pentesting-api", "/web", "api", "sql", "jwt",
    "ssrf", "privilege-escalation",
]


def download_zip(branch: str) -> zipfile.ZipFile:
    url = f"https://codeload.github.com/{REPO}/zip/refs/heads/{branch}"
    print(f"downloading {url} ...")
    with urllib.request.urlopen(url, timeout=600) as r:  # noqa: S310
        data = r.read()
    print(f"  got {len(data) // (1024 * 1024)} MB")
    return zipfile.ZipFile(io.BytesIO(data))


def iter_md_from_zip(zf: zipfile.ZipFile):
    for name in zf.namelist():
        if name.lower().endswith(".md") and not name.endswith("/"):
            rel = name.split("/", 1)[1] if "/" in name else name  # strip top dir
            yield rel, zf.read(name)


def iter_md_from_dir(root: str):
    base = Path(root)
    for p in base.rglob("*.md"):
        if p.is_file():
            yield str(p.relative_to(base)).replace("\\", "/"), p.read_bytes()


def want(rel: str, filters: list[str], take_all: bool) -> bool:
    if take_all:
        return True
    low = rel.lower()
    return any(k in low for k in filters)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--all", action="store_true", help="copy every .md")
    ap.add_argument("--filter", default=",".join(DEFAULT_FILTER),
                    help="comma-separated path keywords to include")
    ap.add_argument("--dest", default="docs/hacktricks")
    ap.add_argument("--from-dir", default=None,
                    help="copy from an already-cloned repo instead of downloading")
    ap.add_argument("--branch", default="master")
    args = ap.parse_args()

    filters = [f.strip().lower() for f in args.filter.split(",") if f.strip()]
    dest = Path(args.dest)
    dest.mkdir(parents=True, exist_ok=True)

    source = (iter_md_from_dir(args.from_dir) if args.from_dir
              else iter_md_from_zip(download_zip(args.branch)))

    total = copied = 0
    for rel, data in source:
        total += 1
        if not want(rel, filters, args.all):
            continue
        if not data.decode("utf-8", "replace").strip():
            continue  # skip empty files
        (dest / rel.replace("/", "__")).write_bytes(data)  # flatten, keep origin
        copied += 1

    print(f"scanned {total} .md files; copied {copied} into {dest}/")
    if copied == 0:
        print("  (0 copied — folder names may have changed upstream; "
              "try --all, or pass --filter with your own keywords)")
    else:
        print(f"  next: python rag_cli.py index docs/ "
              f"--embedder ollama --embed-model nomic-embed-text")


if __name__ == "__main__":
    main()