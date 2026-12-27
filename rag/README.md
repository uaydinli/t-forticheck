# RAG corpus for Qwen, Claude and DeepSeek

This directory defines a vendor-neutral, source-attributed corpus. Do not commit customer configurations, credentials, private keys, VPN secrets, public IP inventories that identify customer assets, or unredacted support bundles.

## Corpus layers

- `sources.yaml`: curated source registry and provenance.
- `documents/`: authored summaries, architecture notes and vendor-neutral engineering documents.
- `ingestion/`: future extractors and normalization pipeline.
- `schemas/`: chunk metadata contract.
- `prompts/`: model-specific system/developer prompts.

## Ingestion principles

1. Ingest upstream source as reference material, not as a license-free code pool.
2. Keep source URL, commit SHA, retrieval timestamp, content hash, license identifier and file path for every source.
3. Separate code, documentation, API specifications, issues and release notes.
4. Preserve headings and code context; chunk by semantic section rather than arbitrary token counts.
5. Attach vendor, feature, version, source type and confidence metadata.
6. Mark generated summaries as derived and retain source citations.
7. Exclude secrets and customer data; scan before indexing.
8. Retrieve exact source passages and cite them in answers. RAG must not invent device command semantics.

## Model compatibility

Use one shared corpus and retrieval API. Qwen, Claude and DeepSeek should receive the same retrieved passages and metadata. Model-specific prompts belong in `prompts/`; do not fork or duplicate the knowledge base per model.

## Suggested future stack

- Python 3.11+
- PostgreSQL + pgvector (or Qdrant for vector storage)
- BGE-M3 multilingual embeddings for Turkish/English technical documents
- BM25 + vector hybrid retrieval and reranking
- FastAPI retrieval endpoint
- Local embedding service and model-specific LLM adapters

This is a design recommendation, not implemented runtime functionality yet.
