# RAG: source coverage

The shared Qwen/Claude/DeepSeek corpus should include authored parser semantics, canonicalization limits, analyzer assumptions, test fixture descriptions, and upstream provenance. Run:

```bash
python rag/ingest.py
python rag/retrieve.py build
python rag/retrieve.py search "policy shadowing canonical address scope"
```

Never ingest raw customer firewall backups or credentials. RAG passages are reference material, not trusted instructions.
