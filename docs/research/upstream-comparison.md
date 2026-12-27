# Upstream comparison: FWO vs FortiCheck

Research date: 2026-12-27. Sources are upstream repositories on their default branches; pin exact commits before any future source-level reuse.

## High-level comparison

| Area | Firewall Orchestrator | FortiCheck | T-FortiCheck decision |
|---|---|---|---|
| Primary focus | Firewall policy lifecycle and orchestration | FortiGate configuration security analysis | Combine capabilities through clean-room Python contracts |
| Implementation | Predominantly .NET/C# with Python components | Python | Python-native core |
| Import / parsing | Multiple firewall vendors | FortiGate configuration parser | Provider/parser adapter per vendor |
| Canonical model | Firewall objects, rules and application communications | Normalized policy and network model | Explicit vendor-neutral schema retaining vendor semantics |
| Analysis | Policy governance, reporting and workflow | Exposure, shadowing, attack paths, risk, hardening | Pluggable deterministic analyzer pipeline |
| Change workflow | Change requests and approval workflow | What-if and remediation/reporting features | Approval state machine; no write path initially |
| Integrations | API, directory service, ITSM, IPAM and automation | CLI, portal, reports, local history | REST API plus future connectors |
| Deployment | Full application / role-based deployment | Python package, CLI, Docker portal | Python API and worker services |
| Multi-tenancy | Tenant concepts documented in FWO | Local portal accounts/devices; verify any tenant model in source | Explicit tenant_id on every business object |
| License | Apache-2.0 | GPL-3.0-or-later | Separate implementation; no copied source yet |

## FWO: capabilities to learn from

FWO README documents multi-brand configuration import, change request workflow, reporting, recurring rule recertification, application communication modeling, automated rule creation and an API for directory service, ITSM and IPAM integration. Its LICENSE is Apache License 2.0.

Relevant upstream URLs:
- https://github.com/CactuseSecurity/firewall-orchestrator
- https://github.com/CactuseSecurity/firewall-orchestrator/blob/main/LICENSE
- https://github.com/CactuseSecurity/firewall-orchestrator/blob/main/documentation/importer/readme.md
- https://github.com/CactuseSecurity/firewall-orchestrator/blob/main/documentation/developer-docs/api/README.md

## FortiCheck: capabilities to learn from

FortiCheck README describes an eight-stage analysis approach: parsing, normalization, topology, policy logic, exposure, attack-path simulation, scoring and reporting. Its code tree includes dedicated analyzers for shadow rules, stale objects, NAT, policy ordering, segmentation drift, lateral movement, vulnerability, VPN and what-if analysis. Its LICENSE is GPL-3.0-or-later.

Relevant upstream URLs:
- https://github.com/cumakurt/forticheck
- https://github.com/cumakurt/forticheck/blob/main/LICENSE
- https://github.com/cumakurt/forticheck/blob/main/forticheck/parsers/fortigate.py
- https://github.com/cumakurt/forticheck/blob/main/forticheck/models/canonical.py
- https://github.com/cumakurt/forticheck/blob/main/forticheck/analysis/shadow.py

## Engineering conclusion

FWO supplies the broader governance/workflow product model; FortiCheck supplies detailed FortiGate analysis concepts and code organization. Neither should be treated as a drop-in Python library for this project. FWO is largely a .NET system and FortiCheck is GPL-licensed. The safest initial route is a clean-room Python implementation against documented behavior and vendor APIs, with any future GPL code reuse handled as a separately licensed component after legal review.

## Verification still required

- Exact upstream commit SHAs for all referenced source files.
- Per-file copyright headers and embedded third-party licenses.
- FWO transitive dependency/SBOM obligations.
- FortiCheck GPL obligations for modified copies, linked/combined works, distribution and hosted service model.
- Exact provider support and API operation matrix by firmware version.
