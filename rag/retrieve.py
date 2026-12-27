"""Local SQLite FTS5 retrieval for the shared Qwen/Claude/DeepSeek RAG corpus."""
from __future__ import annotations

import argparse
import json
import sqlite3
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CORPUS = ROOT / "rag" / "build" / "corpus.jsonl"
DEFAULT_DB = ROOT / "rag" / "build" / "rag.sqlite3"


def build_index(corpus: Path = DEFAULT_CORPUS, database: Path = DEFAULT_DB) -> int:
    if not corpus.exists():
        raise FileNotFoundError(f"RAG corpus not found: {corpus}; run rag/ingest.py first")
    database.parent.mkdir(parents=True, exist_ok=True)
    if database.exists():
        database.unlink()
    connection = sqlite3.connect(database)
    try:
        connection.execute(
            """CREATE VIRTUAL TABLE chunks USING fts5(
                chunk_id UNINDEXED, source_id UNINDEXED, source_url UNINDEXED,
                source_path UNINDEXED, license UNINDEXED, source_type UNINDEXED,
                text, tokenize='unicode61'
            )"""
        )
        count = 0
        with corpus.open(encoding="utf-8") as stream:
            for line in stream:
                record: dict[str, Any] = json.loads(line)
                connection.execute(
                    """INSERT INTO chunks VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (
                        record["chunk_id"], record["source_id"], record["source_url"],
                        record["source_path"], record["license"], record["source_type"],
                        record["text"],
                    ),
                )
                count += 1
        connection.commit()
        return count
    finally:
        connection.close()


def search(
    query: str, database: Path = DEFAULT_DB, limit: int = 5
) -> list[dict[str, str | float]]:
    if not query.strip():
        raise ValueError("RAG query must not be empty")
    if not database.exists():
        raise FileNotFoundError(f"RAG index not found: {database}; build the index first")
    terms = [term.replace('"', '""') for term in query.split() if term.strip()]
    match_query = " OR ".join(f'"{term}"' for term in terms)
    connection = sqlite3.connect(database)
    connection.row_factory = sqlite3.Row
    try:
        rows = connection.execute(
            """SELECT chunk_id, source_id, source_url, source_path, license,
                      source_type, text, bm25(chunks) AS score
               FROM chunks WHERE chunks MATCH ? ORDER BY score LIMIT ?""",
            (match_query, max(1, min(limit, 20))),
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        connection.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="T-FortiCheck local RAG retrieval")
    subparsers = parser.add_subparsers(dest="command", required=True)
    build_parser = subparsers.add_parser("build", help="Build SQLite FTS5 index")
    build_parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS)
    build_parser.add_argument("--db", type=Path, default=DEFAULT_DB)
    search_parser = subparsers.add_parser("search", help="Search indexed RAG chunks")
    search_parser.add_argument("query")
    search_parser.add_argument("--db", type=Path, default=DEFAULT_DB)
    search_parser.add_argument("--limit", type=int, default=5)
    args = parser.parse_args()
    if args.command == "build":
        print(f"Indexed {build_index(args.corpus, args.db)} chunks into {args.db}")
    else:
        for item in search(args.query, args.db, args.limit):
            print(json.dumps(item, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
