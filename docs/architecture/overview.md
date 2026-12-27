# Architecture overview

## Design decision

Implement a Python-native, vendor-neutral core. Use FWO as a functional reference for product capabilities (inventory, policy lifecycle, approvals, reporting and API integration) and FortiCheck as a functional reference for firewall configuration analysis (parser, normalized model, exposure, attack paths, findings and reporting). This repository does not currently import source code from either upstream.

## Logical components

1. **Inventory and tenancy** — tenant, customer, site, device and credential references.
2. **Provider adapters** — one adapter per vendor; read-only collection first.
3. **Canonical model** — common policy, address, service, zone, interface and route models.
4. **Analysis pipeline** — parser validation, object resolution, broad rules, shadowing, overlap, unused rules, NAT review, segmentation and attack-path analysis.
5. **Workflow** — request, validation, peer review, approval, maintenance window, execution, verification and rollback.
6. **Evidence and reports** — immutable audit events, source snapshots, findings and customer-facing reports.
7. **RAG corpus** — source documents with URL, commit, retrieval date, license, hashes and chunk metadata.

## Safety invariants

- Read-only credentials and provider methods are the only supported device access in the foundation release.
- No analyzer may emit executable remediation commands.
- No write operation without tenant-scoped authorization, approval, pre-change snapshot, diff, maintenance window, post-change verification and rollback plan.
- Raw credentials and secrets must never enter logs, RAG documents, fixtures or model prompts.
- Vendor semantic differences must remain explicit; do not normalize away policy order, implicit deny, NAT stage, address negation, zones or service resolution.
- All analysis results must carry device, tenant, source snapshot and analyzer version provenance.

## Planned phases

- P0: repository foundation, license map, canonical contract, tests and RAG metadata.
- P1: FortiGate offline parser and analyzers.
- P2: FWO-inspired workflow, inventory, audit and report lifecycle.
- P3: Juniper SRX, Cisco, OPNsense and pfSense read-only adapters.
- P4: RBAC, multi-tenant API and durable storage.
- P5: approval-gated configuration changes; disabled until safety tests pass.
