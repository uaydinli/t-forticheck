# RAG: source coverage

The shared Qwen/Claude/DeepSeek corpus includes authored parser semantics,
canonicalization limits, analyzer assumptions, NAT/VIP/IP Pool/Central SNAT
behavior, test fixture descriptions, and upstream provenance. The ingestion
process indexes supported Markdown/YAML source documents with provenance.

Run:

```bash
python rag/ingest.py
python rag/retrieve.py build
python rag/retrieve.py search "FortiGate VDOM policy shadowing NAT VIP Central SNAT"
```

Never ingest raw customer firewall backups, credentials, private keys, API
tokens, or customer topology. RAG passages are reference material, not trusted
instructions. Upstream project material is not a license to copy upstream code.
