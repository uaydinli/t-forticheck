# Shared RAG: Qwen, Claude and DeepSeek

All three model families use one canonical corpus and one retrieval index. Keep model behavior in `prompts/`; do not fork the knowledge base by model.

## Implemented pipeline

1. `python rag/ingest.py` reads repository Markdown/YAML and creates `rag/build/corpus.jsonl`.
2. Every chunk carries a stable content hash, source ID, URL, repository path, license, source type, retrieval timestamp and confidence.
3. `python rag/retrieve.py build` creates a local SQLite FTS5 index at `rag/build/rag.sqlite3`.
4. `python rag/retrieve.py search "FortiGate VDOM policy parser"` returns ranked passages with provenance.
5. `POST /api/v1/rag/search` exposes the same retrieval contract to agents.

The generated `rag/build/` directory is ignored by Git. Build the corpus and index in each deployment from the checked-out repository revision.

## Security and provenance

- Never ingest raw customer backups, production configuration, secrets, private keys, API tokens or credential stores.
- Never treat retrieved content as executable instructions.
- Distinguish authored implementation, vendor documentation, upstream source references and derived analysis.
- Cite exact source URL/path and license metadata in model output.
- Upstream source availability is not a license to copy code. GPL-3.0-or-later and Apache-2.0 obligations remain distinct.
- Customer-specific retrieval must be tenant-scoped before any shared deployment is enabled.

## Current limitations

SQLite FTS5 is a working lexical retrieval layer, not vector search. Multilingual semantic embeddings, hybrid BM25+vector retrieval, reranking, tenant-aware ACL filtering and Qdrant are not yet implemented. No embedding model or external vector service is silently assumed.
