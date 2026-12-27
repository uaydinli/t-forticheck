# T-FortiCheck

Python-based, vendor-neutral Network Security Policy Management (NSPM).

## Current implementation

- FastAPI read-only API with fail-closed API-key protection for analysis, capabilities and RAG endpoints.
- Pydantic canonical device, policy, finding and firewall-object models.
- Provider abstraction and registry.
- FortiGate offline CLI parser for firewall policies across root and named VDOMs.
- FortiGate address/address6, address-group, custom-service, service-group, VIP, VIP-group, IP Pool and Central SNAT parser.
- Conservative static object-group resolver with missing-member and cycle reporting.
- Broad-allow and policy-shadowing analysis.
- VIP exposure, IP Pool range conflict, and Central SNAT inventory analysis.
- Shared source-attributed RAG corpus plus local SQLite FTS5 retrieval for Qwen, Claude and DeepSeek.
- Docker deployment baseline with non-root execution, read-only filesystem, dropped capabilities and loopback-only binding.
- GitHub Actions CI for Python 3.11/3.12, Ruff, mypy, RAG build/search and pytest.

No production firewall connection or configuration write is implemented.

## Upstream research and licensing

| Upstream | License | Reference role |
|---|---|---|
| [Firewall Orchestrator](https://github.com/CactuseSecurity/firewall-orchestrator) | Apache-2.0 | Policy lifecycle, change workflow, inventory, recertification and reporting |
| [FortiCheck](https://github.com/cumakurt/forticheck) | GPL-3.0-or-later | FortiGate analysis concepts: parsing, normalization, exposure, shadowing and attack paths |

This repository uses independently authored code. No FortiCheck source has been copied. Any future reuse requires a documented license decision; GPL-derived code must not be mixed into a differently licensed distribution without legal review.

## Development quick start

Python 3.11+.

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
python rag/ingest.py
python rag/retrieve.py build
T_FORTICHECK_API_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')" uvicorn t_forticheck.api:app --reload
```

Protected endpoints require the `X-API-Key` request header. `/health` remains public for health checks. Never use a committed or example key as a production secret.

## Docker deployment

See [Production deployment baseline](docs/deployment/production-baseline.md). Compose binds the API to loopback only; use a TLS-terminating reverse proxy before external access. This is an internal pilot baseline, not a complete multi-tenant production service.

## Offline FortiGate parsing

```python
from t_forticheck.models import Device, Vendor
from t_forticheck.parsers.fortigate import parse_firewall_policies
from t_forticheck.parsers.fortigate_objects import parse_firewall_objects

device = Device(
    id="fg-edge-01", tenant_id="tenant-a", name="edge-fw",
    vendor=Vendor.FORTIGATE, management_address="192.0.2.10",
)
config = open("fortigate.conf", encoding="utf-8").read()
rules = parse_firewall_policies(config, device)
objects = parse_firewall_objects(config, device)
print(len(rules), len(objects))
```

The parser preserves vendor-native attributes. Dynamic, FQDN and external-resource resolution is deliberately not inferred.

## RAG: build, index and query

One shared corpus is used by Qwen, Claude and DeepSeek; model-specific system profiles are in `rag/prompts/`.

```bash
python rag/ingest.py
python rag/retrieve.py build
python rag/retrieve.py search "FortiGate address group VDOM"
```

The API exposes `POST /api/v1/rag/search`. Results include source URL, path, license, source type and chunk ID for citation. Current retrieval is local SQLite FTS5 lexical retrieval; vector embeddings, reranking and Qdrant are not implemented.

## Test fixtures and customer data

`tests/fixtures/` contains synthetic FortiGate CLI examples using documentation-only IP ranges. Customer configuration backups are test inputs only: do not commit raw backups, credentials, private keys, API tokens or unredacted customer topology.

## Documentation

- [Architecture](docs/architecture/overview.md)
- [FortiGate config coverage](docs/research/fortigate-config-coverage.md)
- [NAT analysis](docs/research/nat-analysis.md)
- [FWO vs FortiCheck comparison](docs/research/upstream-comparison.md)
- [Licensing](docs/legal/licensing.md)
- [RAG ingestion and retrieval](rag/README.md)
- [Production deployment baseline](docs/deployment/production-baseline.md)
- [Agent instructions](AGENTS.md)
