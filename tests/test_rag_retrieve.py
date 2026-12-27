import json
from pathlib import Path

from t_forticheck.rag import build_index, search


def test_builds_searchable_provenance_index(tmp_path: Path) -> None:
    corpus = tmp_path / "corpus.jsonl"
    database = tmp_path / "rag.sqlite3"
    record = {
        "chunk_id": "abc:0",
        "source_id": "test-source",
        "source_url": "https://example.invalid/doc",
        "source_path": "docs/test.md",
        "license": "project-internal",
        "source_type": "authored_documentation",
        "text": "FortiGate address groups contain member references.",
    }
    corpus.write_text(json.dumps(record) + "\n", encoding="utf-8")
    assert build_index(corpus, database) == 1
    results = search("FortiGate address groups", database)
    assert len(results) == 1
    assert results[0]["source_url"] == record["source_url"]
    assert "member references" in str(results[0]["text"])
