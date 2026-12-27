# FortiGate NAT inventory and VIP exposure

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
policies in the same device, tenant, and VDOM. It reports:

- `vip_inventory`: static VIP has no matching enabled accept policy.
- `vip_exposure`: matching enabled accept policy has an unrestricted source
  address or source interface.

Static IP literals and ordered IP ranges are retained as evidence. FQDN,
dynamic objects, unresolved names, and unsupported values are not resolved.

## Explicit limitations

This is a review aid, not proof of Internet reachability. The analyzer does not
model routing, upstream filtering, VIP port-forward corner cases, schedules,
identity matching, security profiles, Central NAT precedence, policy route,
implicit behavior, or all FortiOS defaults. It does not currently calculate
Central SNAT overlap or IP pool exhaustion. Central SNAT maps and IP pools are
inventoried only. No configuration write operation is implemented.

## Safety

Findings must be reviewed against the full device configuration and operational
traffic before changes. Never automatically delete or modify a VIP or NAT rule
based on these findings alone.
