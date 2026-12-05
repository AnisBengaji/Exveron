#!/usr/bin/env python3
"""Fetch security knowledge sources into docs/ for the RAG knowledge base.

Each source is a public repo of markdown. This downloads a source as a zip and
copies a focused slice of .md files into its own docs/ subfolder, so you can
grow the corpus one source at a time, then run a single re-index.

  python scripts/fetch_sources.py --source hacktricks
  python scripts/fetch_sources.py --source payloads
  python scripts/fetch_sources.py --source wstg
  python scripts/fetch_sources.py --source all          # all of the above
  python scripts/fetch_sources.py --source payloads --all        # every .md
  python scripts/fetch_sources.py --source hacktricks --filter web,sql,jwt
  python scripts/fetch_sources.py --source wstg --from-dir C:\\path\\to\\wstg

Licenses (keep attribution; fine for personal study, check before republishing):
  hacktricks  CC-BY-SA-4.0 (c) Carlos Polop
  payloads    PayloadsAllTheThings (swisskyrepo) - check repo LICENSE
  wstg        OWASP Web Security Testing Guide - CC-BY-SA
"""
from __future__ import annotations

import argparse
import io
import sys
import urllib.request
import zipfile
from pathlib import Path

# name -> repo, default branch, default path-keyword filter, dest subfolder.
# An empty filter means "take every .md in that source".
SOURCES = {
    "hacktricks": {
        "repo": "HackTricks-wiki/hacktricks", "branch": "master",
        "dest": "docs/hacktricks",
        "filter": ["pentesting-web", "network-services-pentesting",
                   "linux-hardening", "windows-hardening", "pentesting-api",
                   "/web", "api", "sql", "jwt", "ssrf", "privilege-escalation"],
    },
    "payloads": {
        "repo": "swisskyrepo/PayloadsAllTheThings", "branch": "master",
        "dest": "docs/payloads", "filter": [],  # all of it is payloads
    },
    "wstg": {
        "repo": "OWASP/wstg", "branch": "master",
        "dest": "docs/wstg", "filter": ["document"],  # the guide chapters
    },
}


def download_zip(repo: str, branch: str) -> zipfile.ZipFile:
    url = f"https://codeload.github.com/{repo}/zip/refs/heads/{branch}"
    print(f"  downloading {url} ...")
    with urllib.request.urlopen(url, timeout=600) as r:  # noqa: S310
        data = r.read()
    print(f"    got {len(data) // (1024 * 1024)} MB")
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
    if take_all or not filters:   # empty filter = take everything
        return True
    low = rel.lower()
    return any(k in low for k in filters)


def fetch_one(name: str, args) -> None:
    cfg = SOURCES[name]
    filters = ([f.strip().lower() for f in args.filter.split(",") if f.strip()]
               if args.filter else cfg["filter"])
    dest = Path(args.dest or cfg["dest"])
    dest.mkdir(parents=True, exist_ok=True)

    print(f"[{name}] -> {dest}/")
    source = (iter_md_from_dir(args.from_dir) if args.from_dir
              else iter_md_from_zip(download_zip(cfg["repo"],
                                                 args.branch or cfg["branch"])))

    total = copied = 0
    for rel, data in source:
        total += 1
        if not want(rel, filters, args.all):
            continue
        if not data.decode("utf-8", "replace").strip():
            continue
        (dest / rel.replace("/", "__")).write_bytes(data)  # flatten, keep origin
        copied += 1
    print(f"[{name}] scanned {total} .md; copied {copied} into {dest}/")
    if copied == 0:
        print(f"[{name}] (0 copied - try --all or adjust --filter)")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", required=True,
                    choices=[*SOURCES.keys(), "all"])
    ap.add_argument("--all", action="store_true", help="copy every .md")
    ap.add_argument("--filter", default=None,
                    help="comma-separated path keywords (overrides the default)")
    ap.add_argument("--dest", default=None, help="override destination folder")
    ap.add_argument("--from-dir", default=None,
                    help="copy from an already-cloned repo (one --source only)")
    ap.add_argument("--branch", default=None)
    args = ap.parse_args()

    names = list(SOURCES.keys()) if args.source == "all" else [args.source]
    if args.from_dir and len(names) != 1:
        sys.exit("--from-dir works with a single --source, not 'all'.")
    for name in names:
        fetch_one(name, args)
    print("\nnext: python rag_cli.py index docs/ "
          "--embedder ollama --embed-model nomic-embed-text")


if __name__ == "__main__":
    main()