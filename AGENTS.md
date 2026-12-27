# Agent instructions

- Language: Python 3.11+; type hints required.
- Do not change production firewall configurations.
- Read-only device access is mandatory in current phase.
- Never store credentials in source, fixtures, RAG or logs.
- Every domain model and query must be tenant-scoped.
- Preserve vendor-specific rule semantics and policy order.
- Add pytest coverage for each behavior.
- Use Ruff and mypy; pin compatible dependency ranges in pyproject.toml.
- Do not copy FWO or FortiCheck source code without license review.
- Record upstream provenance for every imported factual claim.
- Qwen, Claude and DeepSeek share the same RAG corpus.
