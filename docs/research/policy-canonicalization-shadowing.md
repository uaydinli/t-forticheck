# Policy canonicalization and shadowing

## Canonical address scope

The canonicalizer currently supports:
- IPv4 subnet objects represented by FortiOS `set subnet <ip> <netmask>`.
- IPv6 prefixes represented by `set ip6 <prefix>`.
- IPv4/IPv6 address ranges represented by `set start-ip` and `set end-ip`.
- Literal IP prefixes and the explicit universal aliases `all`, `any`, `0.0.0.0/0`, and `::/0`.
- Static address and address-group references, including nested groups.

FQDN, geography, wildcard, dynamic address, ISDB, interface-subnet and external-resource objects are intentionally unsupported by the current canonicalizer. They are retained by the parser but are not guessed into IP networks.

## Canonical service scope

Supported:
- Custom TCP, UDP and SCTP port ranges.
- Nested service groups.
- A conservative explicit built-in service map (HTTP, HTTPS, SSH, DNS, NTP, SNMP, SMTP, RDP and selected common services).
- Explicit `ALL` / `any` service scope.

Unmapped FortiGate built-ins, IP protocol services and incomplete protocol definitions are treated as unsupported, not as wildcard matches.

## Shadowing semantics

A later enabled rule is reported only when an earlier enabled rule in the same device and VDOM fully covers its:
- source and destination interfaces,
- source and destination address sets,
- service/protocol/port set,
- policy position.

Unsupported or unresolved dimensions cause the comparison to be skipped. The analyzer reports the first earlier covering rule per later rule. It does not claim that the rule is redundant where schedule, user identity, security profiles, central NAT, VIP/DNAT, policy route, or other unmodeled FortiOS dimensions can affect effective behavior.

The finding is a review candidate, not an instruction to delete a rule. Verify full FortiGate semantics and obtain change approval before remediation.

## API

`POST /api/v1/analyze` accepts both canonical `rules` and parsed `objects`. Findings include `analyzer=policy_shadowing` and the earlier/later policy IDs in evidence.
