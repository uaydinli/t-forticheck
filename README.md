# T-FortiCheck

Python-based Network Security Policy Management (NSPM) platform foundation.

## Upstream research

This repository is an independent implementation informed by public upstream product behavior and documentation. It does not copy upstream source files.

| Upstream | License | Intended use |
|---|---|---|
| [Firewall Orchestrator](https://github.com/CactuseSecurity/firewall-orchestrator) | Apache-2.0 | Workflow, rule lifecycle, centralized policy inventory, reporting and integrations |
| [FortiCheck](https://github.com/cumakurt/forticheck) | GPL-3.0-or-later | FortiGate security analysis concepts: parsing, canonicalization, exposure, shadowing, attack paths and reporting |

**Licensing boundary:** FWO is Apache-2.0. FortiCheck is GPL-3.0-or-later. This repository currently contains independently authored code and factual architecture notes only. No FortiCheck source has been copied. Any future code reuse or derivative integration requires an explicit GPL compliance decision and preservation of notices. Do not combine GPL-derived code into a differently licensed distribution without legal review.

## Project goals

- Vendor-neutral policy model and adapter contract.
- Read-only-by-default device integration.
- Tenant isolation and RBAC foundation.
- Policy analysis pipeline and findings schema.
- Change workflow with explicit approval gates.
- RAG corpus with source provenance for Qwen, Claude and DeepSeek.

## Development status

Foundation stage. No production device changes are performed. Write operations remain out of scope until provider-specific validation, approval workflow, rollback and audit controls exist.

## Quick start

Python 3.11+.

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
uvicorn t_forticheck.api:app --reload
pytest
```

## Documentation

- [Architecture](docs/architecture/overview.md)
- [Upstream comparison](docs/research/upstream-comparison.md)
- [Licensing and attribution](docs/legal/licensing.md)
- [RAG build and ingestion](rag/README.md)
- [Agent instructions](AGENTS.md)
