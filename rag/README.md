# RAG corpus: Qwen, Claude and DeepSeek

A shared, source-attributed corpus serves all three model families. Model-specific prompts live in prompts/; do not fork knowledge per model.

## Ingestion contract
- Persist URL, commit SHA, retrieval timestamp, content hash, license, path and source type.
- Keep source code, documentation, API specs, issues and release notes as distinct source types.
- Chunk semantically while preserving headings and code context.
- Exclude credentials, private keys, tokens and customer configuration.
- Keep derived summaries linked to source passages.
- Retrieve exact passages and cite them. Never invent vendor command semantics.
- Do not use retrieved upstream code as permission to copy it into this project.

## Proposed runtime
Python 3.11+, PostgreSQL+pgvector or Qdrant, multilingual BGE-M3 embeddings, BM25+vector hybrid retrieval, reranking and FastAPI retrieval endpoint. The ingestion/indexing runtime is a separate implementation phase.
