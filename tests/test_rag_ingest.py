import json
from pathlib import Path
from rag.ingest import build_corpus

def test_ingestion_creates_provenance_and_excludes_secrets(tmp_path:Path)->None:
    root=tmp_path/"repo"
    (root/"docs").mkdir(parents=True)
    (root/"docs"/"guide.md").write_text("# Guide\n\nSafe content.",encoding="utf-8")
    (root/"docs"/"unsafe.md").write_text("api_key = abcdefghijklmnop",encoding="utf-8")
    output=tmp_path/"corpus.jsonl"
    count=build_corpus(root,output)
    records=[json.loads(line) for line in output.read_text(encoding="utf-8").splitlines()]
    assert count==1
    assert records[0]["source_path"]=="docs/guide.md"
    assert records[0]["content_hash"]
    assert records[0]["source_url"].startswith("https://github.com/")
