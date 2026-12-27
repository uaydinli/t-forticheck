# T-FortiCheck

Python-based, vendor-neutral Network Security Policy Management (NSPM).

## Current implementation

- FastAPI read-only API: health, capabilities and offline policy analysis.
- Pydantic canonical device, policy and finding models.
- Provider abstraction and registry.
- FortiGate offline CLI backup parser for `config firewall policy`.
- Initial deterministic broad-allow policy analyzer.
- RAG documentation ingestion to provenance-aware JSONL chunks.
- GitHub Actions CI for Python 3.11/3.12, Ruff, mypy and pytest.

No production firewall connection or configuration write is implemented.

## Upstream research and licensing

| Upstream | License | Reference role |
|---|---|---|
| [Firewall Orchestrator](https://github.com/CactuseSecurity/firewall-orchestrator) | Apache-2.0 | Policy lifecycle, change workflow, inventory, recertification and reporting |
| [FortiCheck](https://github.com/cumakurt/forticheck) | GPL-3.0-or-later | FortiGate analysis concepts: parsing, canonicalization, exposure, shadowing and attack paths |

This repository uses independently authored code. No FortiCheck source has been copied. Any future reuse requires a documented license decision; GPL-derived code must not be mixed into a differently licensed distribution without legal review.

## Quick start

Python 3.11+.

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
uvicorn t_forticheck.api:app --reload
pytest
```

## Offline FortiGate parser

```python
from t_forticheck.models import Device, Vendor
from t_forticheck.parsers.fortigate import parse_firewall_policies

device = Device(
    id="fg-edge-01",
    tenant_id="tenant-a",
    name="edge-fw",
    vendor=Vendor.FORTIGATE,
    management_address="192.0.2.10",
)
with open("fortigate.conf", encoding="utf-8") as stream:
    rules = parse_firewall_policies(stream.read(), device)
print([rule.model_dump() for rule in rules])
```

The parser only reads the supplied text export. It does not connect to or modify a firewall. Named address/service object resolution and policy semantic validation are not yet implemented.

## RAG corpus

One shared corpus is intended for Qwen, Claude and DeepSeek. Model-specific system profiles are in `rag/prompts/`.

```bash
python rag/ingest.py
```

This creates `rag/build/corpus.jsonl` from local Markdown/YAML documentation. It is not yet a vector database or live retrieval API.

## Documentation

- [Architecture](docs/architecture/overview.md)
- [FWO vs FortiCheck comparison](docs/research/upstream-comparison.md)
- [Licensing](docs/legal/licensing.md)
- [RAG ingestion](rag/README.md)
- [Agent instructions](AGENTS.md)
