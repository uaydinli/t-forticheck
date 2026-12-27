# FWO vs FortiCheck

Research date: 2026-12-27. Reviewed default branch tips.

| Area | FWO | FortiCheck | T-FortiCheck direction |
|---|---|---|---|
| Focus | Policy lifecycle and orchestration | FortiGate configuration security analysis | Clean-room Python contracts |
| Implementation | Predominantly .NET/C# with Python components | Python | Python-native core |
| Parsing | Multi-vendor | FortiGate parser | Per-vendor adapters |
| Analysis | Governance, recertification, reporting | Exposure, shadowing, attack paths, risk, hardening | Deterministic analyzer pipeline |
| Workflow | Change requests and approval | CLI/portal, what-if, reports | Separate approval state machine |
| Integrations | API, directory, ITSM, IPAM | CLI, portal, local history | REST and future connectors |
| License | Apache-2.0 | GPL-3.0-or-later | No source copying before compliance decision |

FWO documented features: multi-brand imports, change requests, reports, rule recertification, application communication modeling, automated rule creation and integration API.

FortiCheck documents parsing, normalization, topology, policy logic, exposure, attack-path simulation, scoring and reporting. Its source tree contains shadowing, stale-object, NAT, policy-ordering, segmentation, lateral-movement, vulnerability, VPN and what-if analyzers.

Sources:
- https://github.com/CactuseSecurity/firewall-orchestrator
- https://github.com/CactuseSecurity/firewall-orchestrator/blob/main/LICENSE
- https://github.com/CactuseSecurity/firewall-orchestrator/blob/main/documentation/importer/readme.md
- https://github.com/cumakurt/forticheck
- https://github.com/cumakurt/forticheck/blob/main/LICENSE
- https://github.com/cumakurt/forticheck/blob/main/forticheck/parsers/fortigate.py
- https://github.com/cumakurt/forticheck/blob/main/forticheck/models/canonical.py
- https://github.com/cumakurt/forticheck/blob/main/forticheck/analysis/shadow.py

Conclusion: FWO is the broader governance reference; FortiCheck is the deeper FortiGate analysis reference. Neither is a drop-in Python library. Implement equivalent contracts independently unless an approved source-reuse plan establishes license compliance.
