# FortiGate NAT inventory and analysis

## Scope

The read-only parser inventories these FortiOS sections while preserving native
attributes and VDOM scope:

- `config firewall vip` and `vipgrp`
- `config firewall ippool`
- `config firewall central-snat-map`

The existing firewall policy parser separately retains policy NAT as
`PolicyRule.nat`. Policy NAT and Central SNAT are not merged into one semantic
model.

## Analysis

VIP exposure analysis links a VIP (or a nested VIP group) to enabled `accept`
policies in the same device, tenant, and VDOM. It reports unreferenced static
VIPs and enabled policies with unrestricted source address or interface scope.

IP Pool analysis validates explicit start/end IP pairs and reports overlapping
ranges within the same device, tenant, and VDOM. Central SNAT analysis reports
references to missing IP Pools and identical explicitly configured selector
tuples. It does not assume omitted selector fields have a particular default.

## Explicit limitations

This is a review aid, not proof of Internet reachability. The analyzer does not
model routing, upstream filtering, VIP port-forward corner cases, schedules,
identity matching, security profiles, Central NAT precedence, policy route,
implicit behavior, or all FortiOS defaults. Duplicate Central SNAT selectors
are review candidates, not proof of shadowing. IP Pool overlap may be intentional.
Pool capacity/exhaustion, dynamic objects, FQDN, and semantic address-group
expansion for Central SNAT selectors are not calculated.

## Safety

Findings must be reviewed against the full device configuration and operational
traffic before changes. Never automatically delete or modify a VIP, IP Pool,
or NAT rule based on these findings alone. Configuration writes remain disabled.
