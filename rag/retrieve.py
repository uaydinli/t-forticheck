"""CLI for building and querying the local T-FortiCheck RAG index."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from t_forticheck.rag import DEFAULT_CORPUS, DEFAULT_DB, build_index, search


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
