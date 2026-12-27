# Architecture overview

Python-native, vendor-neutral NSPM. FWO is the functional reference for inventory, policy lifecycle, approvals, reporting and integrations. FortiCheck is the functional reference for offline analysis: parsing, normalization, topology, exposure, policy logic, attack paths, scoring and reporting. Initial implementation uses independently authored contracts and does not copy upstream source.

## Components
1. Inventory and tenancy: tenants, customers, sites, devices and secret references.
2. Provider adapters: one per vendor; read-only collection first.
3. Canonical model: policy, address, service, zone, interface and route.
4. Analysis: parser validation, object resolution, broad rules, shadowing, overlap, stale objects, NAT, segmentation and attack paths.
5. Workflow: request, validation, peer review, approval, maintenance window, execution, verification and rollback.
6. Evidence: immutable audit events, snapshots and findings with provenance.
7. RAG: source URL, commit, retrieval date, license, hashes and chunk metadata.

## Safety invariants
- Only read-only device access in foundation release.
- No analyzer emits executable remediation commands.
- Every business query must be tenant-scoped.
- No write without authorization, approval, pre-change snapshot, diff, maintenance window, verification and rollback.
- Never store secrets in logs, fixtures, RAG or model prompts.
- Preserve vendor semantics: policy order, implicit deny, NAT stage, negation and object resolution.
- Findings record tenant, device, source snapshot and analyzer version.

## Phases
P0 foundation; P1 FortiGate offline parser/analyzers; P2 workflow and reports; P3 Juniper/Cisco/OPNsense/pfSense read-only adapters; P4 RBAC and durable storage; P5 approval-gated writes after safety gates pass.
