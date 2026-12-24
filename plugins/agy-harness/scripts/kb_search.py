#!/usr/bin/env python3
"""Cross-project SQLite FTS5 knowledge base search CLI for agy-harness v2.0.0.

Zero third-party dependencies (Python 3.9+ stdlib sqlite3 with FTS5).
Uses in-memory FTS5 indexing (<5ms for dozens of markdown modules) so it works inside
strict read-only sandboxes with zero stale-index drift, plus bilingual EN + CJK bigram search.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any

for _stream in (sys.stdin, sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")

PLUGIN_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_KB_DIR = Path(os.environ.get("AGY_KB_DIR") or (PLUGIN_ROOT / "knowledge"))

CJK_RE = re.compile(r"[\u3400-\u9fff\uf900-\ufaff]+")
TOKEN_RE = re.compile(r"[A-Za-z0-9_.-]+|[\u3400-\u9fff\uf900-\ufaff]+")


def cjk_augment(text: str) -> str:
    """Append CJK unigrams & bigrams so SQLite unicode61 FTS5 matches Cantonese/Chinese phrases cleanly."""
    extra: list[str] = []
    for run in CJK_RE.findall(text):
        if len(run) == 1:
            extra.append(run)
        else:
            extra.extend(run[i : i + 2] for i in range(len(run) - 1))
            extra.extend(list(run))
    return text if not extra else text + "\n" + " ".join(extra)


def build_fts_query(raw_query: str) -> str:
    tokens: list[str] = []
    for part in TOKEN_RE.findall(raw_query):
        if CJK_RE.fullmatch(part):
            if len(part) >= 2:
                tokens.extend(part[i : i + 2] for i in range(len(part) - 1))
            else:
                tokens.append(part)
        else:
            cleaned = part.strip(".-_")
            if cleaned:
                tokens.append(cleaned)
    # Deduplicate preserving order
    seen: set[str] = set()
    uniq: list[str] = []
    for t in tokens:
        low = t.lower()
        if low not in seen:
            seen.add(low)
            uniq.append(f'"{t.replace(chr(34), "")}"')
    return " OR ".join(uniq)


def parse_markdown_sections(kb_dir: Path) -> list[dict[str, str]]:
    docs: list[dict[str, str]] = []
    if not kb_dir.is_dir():
        return docs
    for md_file in sorted(kb_dir.glob("*.md")):
        try:
            text = md_file.read_text(encoding="utf-8")
        except OSError:
            continue
        doc_title = md_file.stem
        current_heading = doc_title
        buf: list[str] = []

        def flush() -> None:
            body = "\n".join(buf).strip()
            if body:
                docs.append(
                    {
                        "file": md_file.name,
                        "doc_title": doc_title,
                        "section": current_heading,
                        "body": body,
                    }
                )

        for line in text.splitlines():
            if line.startswith("# "):
                doc_title = line[2:].strip()
                continue
            if line.startswith("## "):
                flush()
                buf = []
                current_heading = line[3:].strip()
                continue
            buf.append(line)
        flush()
    return docs


def open_fts_index(sections: list[dict[str, str]]) -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.execute(
        "CREATE VIRTUAL TABLE kb USING fts5(file UNINDEXED, doc_title, section, body, search_text, tokenize='unicode61')"
    )
    rows = [
        (
            s["file"],
            s["doc_title"],
            s["section"],
            s["body"],
            cjk_augment(f"{s['doc_title']} {s['section']}\n{s['body']}"),
        )
        for s in sections
    ]
    conn.executemany("INSERT INTO kb(file, doc_title, section, body, search_text) VALUES (?, ?, ?, ?, ?)", rows)
    return conn


def search_kb(kb_dir: Path, query: str, limit: int = 3) -> dict[str, Any]:
    t0 = time.perf_counter()
    sections = parse_markdown_sections(kb_dir)
    fts_query = build_fts_query(query)
    if not sections or not fts_query:
        return {
            "query": query,
            "kb_dir": str(kb_dir),
            "total_sections": len(sections),
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 2),
            "results": [],
        }

    conn = open_fts_index(sections)
    try:
        cur = conn.execute(
            """
            SELECT file, doc_title, section, body, bm25(kb) AS score
            FROM kb
            WHERE kb MATCH ?
            ORDER BY score ASC
            LIMIT ?
            """,
            (fts_query, limit),
        )
        hits = [
            {
                "file": row[0],
                "doc_title": row[1],
                "section": row[2],
                "body": row[3],
                "score": round(float(row[4]), 4),
            }
            for row in cur.fetchall()
        ]
    finally:
        conn.close()

    return {
        "query": query,
        "kb_dir": str(kb_dir),
        "total_sections": len(sections),
        "elapsed_ms": round((time.perf_counter() - t0) * 1000, 2),
        "results": hits,
    }


def cmd_stats(kb_dir: Path, as_json: bool) -> int:
    sections = parse_markdown_sections(kb_dir)
    files = sorted({s["file"] for s in sections})
    total_bytes = sum((kb_dir / f).stat().st_size for f in files if (kb_dir / f).is_file())
    # Verify FTS5 works
    conn = open_fts_index(sections)
    conn.close()
    payload = {
        "kb_dir": str(kb_dir),
        "files_count": len(files),
        "files": files,
        "sections_count": len(sections),
        "total_bytes": total_bytes,
        "fts5_ready": True,
    }
    if as_json:
        sys.stdout.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    else:
        print(
            f"[kb_search] OK | files={len(files)} | sections={len(sections)} | bytes={total_bytes:,} | fts5=ready"
        )
    return 0


def cmd_add(kb_dir: Path, topic_file: str, section: str, body: str) -> int:
    kb_dir.mkdir(parents=True, exist_ok=True)
    fname = topic_file if topic_file.endswith(".md") else f"{topic_file}.md"
    target = kb_dir / Path(fname).name
    if not target.exists():
        target.write_text(f"# {Path(fname).stem}\n\n", encoding="utf-8")
    existing = target.read_text(encoding="utf-8")
    sep = "" if existing.endswith("\n\n") else ("\n" if existing.endswith("\n") else "\n\n")
    target.write_text(f"{existing}{sep}## {section.strip()}\n{body.strip()}\n", encoding="utf-8")
    print(f"[kb_search] Appended section '{section.strip()}' -> {target}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Cross-project SQLite FTS5 knowledge base CLI.")
    parser.add_argument("--kb-dir", default=str(DEFAULT_KB_DIR), help="Knowledge markdown directory.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_search = sub.add_parser("search", help="Search cross-project knowledge base with BM25 FTS5.")
    p_search.add_argument("query", help="Search query (English and/or Cantonese/Chinese).")
    p_search.add_argument("--limit", type=int, default=3, help="Max sections to return.")
    p_search.add_argument("--json", action="store_true", help="Output JSON.")

    p_stats = sub.add_parser("stats", help="Show knowledge base stats & verify FTS5.")
    p_stats.add_argument("--json", action="store_true", help="Output JSON.")

    p_add = sub.add_parser("add", help="Append a distilled section to a topic markdown file.")
    p_add.add_argument("--file", required=True, help="Topic filename (e.g. antigravity-harness.md).")
    p_add.add_argument("--section", required=True, help="Section heading.")
    p_add.add_argument("--body", required=True, help="Distilled lesson body.")

    args = parser.parse_args()
    kb_dir = Path(args.kb_dir)

    if args.cmd == "stats":
        return cmd_stats(kb_dir, as_json=args.json)
    if args.cmd == "add":
        return cmd_add(kb_dir, args.file, args.section, args.body)

    res = search_kb(kb_dir, args.query, limit=args.limit)
    if args.json:
        sys.stdout.write(json.dumps(res, ensure_ascii=False, indent=2) + "\n")
    else:
        print(
            f"[kb_search] query={res['query']!r} | hits={len(res['results'])}/{res['total_sections']} | {res['elapsed_ms']}ms"
        )
        for idx, hit in enumerate(res["results"], 1):
            print(f"\n### {idx}. [{hit['file']}] {hit['section']} (bm25={hit['score']})")
            print(hit["body"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
