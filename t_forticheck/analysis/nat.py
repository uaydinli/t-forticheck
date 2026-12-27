"""Conservative FortiGate VIP, IP-pool and Central SNAT analysis."""
from __future__ import annotations

import ipaddress

from t_forticheck.models import Finding, FirewallObject, PolicyRule


def _attribute(item: FirewallObject, key: str) -> list[str]:
    return item.attributes.get(key, [])


def _static_ip_values(values: list[str]) -> list[str]:
    """Return only literal IPs/ranges; never resolve names or dynamic values."""
    result: list[str] = []
    for value in values:
        if "-" in value:
            start, separator, end = value.partition("-")
            if not separator:
                continue
            try:
                first = ipaddress.ip_address(start)
                last = ipaddress.ip_address(end)
            except ValueError:
                continue
            if first.version == last.version and int(first) <= int(last):
                result.append(f"{first}-{last}")
            continue
        try:
            result.append(str(ipaddress.ip_address(value)))
        except ValueError:
            continue
    return result


def _vip_reference_names(objects: list[FirewallObject], vdom: str) -> dict[str, set[str]]:
    """Map each static VIP name to policy-visible VIP or VIP-group names."""
    vips = {
        item.name for item in objects
        if item.vdom == vdom and item.object_type == "virtual_ip"
    }
    groups = {
        item.name: item for item in objects
        if item.vdom == vdom and item.object_type == "virtual_ip_group"
    }
    references = {name: {name} for name in vips}

    def walk(group_name: str, path: set[str], root_name: str) -> None:
        if group_name in path or group_name not in groups:
            return
        for member in groups[group_name].members:
            if member in vips:
                references.setdefault(member, {member}).add(root_name)
            elif member in groups:
                walk(member, path | {group_name}, root_name)

    for group_name in groups:
        walk(group_name, set(), group_name)
    return references


def analyze_vip_exposure(
    rules: list[PolicyRule], objects: list[FirewallObject]
) -> list[Finding]:
    """Identify VIPs referenced by enabled accept policies and conservative risks.

    This does not model Central NAT precedence, VIP port-forward edge cases,
    schedules, identity policies, routing, or upstream reachability.
    """
    findings: list[Finding] = []
    vips = [item for item in objects if item.object_type == "virtual_ip"]
    for vip in vips:
        external = _static_ip_values(_attribute(vip, "extip"))
        mapped = _static_ip_values(_attribute(vip, "mappedip"))
        if not external or not mapped:
            continue

        reference_names = _vip_reference_names(objects, vip.vdom).get(vip.name, {vip.name})
        relevant_rules = [
            rule for rule in rules
            if rule.device_id == vip.device_id
            and rule.tenant_id == vip.tenant_id
            and rule.vdom == vip.vdom
            and rule.enabled
            and rule.action.lower() == "accept"
            and reference_names.intersection(rule.destinations)
        ]
        if not relevant_rules:
            findings.append(Finding(
                finding_id=f"vip-unreferenced:{vip.device_id}:{vip.vdom}:{vip.name}",
                tenant_id=vip.tenant_id,
                device_id=vip.device_id,
                analyzer="vip_inventory",
                severity="low",
                title="VIP is not referenced by an enabled accept policy",
                description=(
                    f"VIP {vip.name} has static external/mapped address data but no "
                    "matching enabled accept policy was found in the same VDOM."
                ),
                remediation="Verify whether the VIP is obsolete or referenced through an unsupported object construct.",
                evidence={"vdom": vip.vdom, "external": external, "mapped": mapped},
            ))
            continue

        for rule in relevant_rules:
            source_unrestricted = any(
                value.lower() in {"all", "any", "0.0.0.0/0", "::/0"}
                for value in rule.sources
            )
            interface_unrestricted = any(
                value.lower() in {"any", "all"} for value in rule.source_zones
            )
            if source_unrestricted or interface_unrestricted:
                findings.append(Finding(
                    finding_id=f"vip-open-source:{rule.device_id}:{rule.vdom}:{rule.policy_id}:{vip.name}",
                    tenant_id=rule.tenant_id,
                    device_id=rule.device_id,
                    rule_id=rule.policy_id,
                    analyzer="vip_exposure",
                    severity="high",
                    title="VIP is permitted by a broadly scoped source policy",
                    description=(
                        f"Enabled accept policy {rule.policy_id} references VIP {vip.name} "
                        "and has an unrestricted source address or source interface."
                    ),
                    remediation="Restrict source addresses and ingress interfaces to the required trusted networks.",
                    evidence={
                        "vdom": rule.vdom,
                        "vip": vip.name,
                        "external": external,
                        "mapped": mapped,
                        "source_addresses": rule.sources,
                        "source_interfaces": rule.source_zones,
                        "services": rule.services,
                    },
                ))
    return findings


def _pool_range(pool: FirewallObject) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address,
                                                ipaddress.IPv4Address | ipaddress.IPv6Address] | None:
    start_values = _attribute(pool, "startip")
    end_values = _attribute(pool, "endip")
    if len(start_values) != 1 or len(end_values) != 1:
        return None
    try:
        start = ipaddress.ip_address(start_values[0])
        end = ipaddress.ip_address(end_values[0])
    except ValueError:
        return None
    if start.version != end.version or int(start) > int(end):
        return None
    return start, end


def _ranges_overlap(
    first: tuple[ipaddress.IPv4Address | ipaddress.IPv6Address,
                 ipaddress.IPv4Address | ipaddress.IPv6Address],
    second: tuple[ipaddress.IPv4Address | ipaddress.IPv6Address,
                  ipaddress.IPv4Address | ipaddress.IPv6Address],
) -> bool:
    first_start, first_end = first
    second_start, second_end = second
    return (
        first_start.version == second_start.version
        and int(first_start) <= int(second_end)
        and int(second_start) <= int(first_end)
    )


def _central_selector(rule: FirewallObject) -> tuple[tuple[str, ...], ...] | None:
    """Build a strict selector only when all dimensions are explicitly present."""
    keys = ("srcintf", "dstintf", "orig-addr", "dst-addr", "protocol", "src-port", "dst-port")
    values = tuple(tuple(_attribute(rule, key)) for key in keys)
    if any(not value for value in values):
        return None
    return values


def analyze_nat_inventory(objects: list[FirewallObject]) -> list[Finding]:
    """Check IP-pool ranges and conservative Central SNAT references/selectors."""
    findings: list[Finding] = []
    pools = [item for item in objects if item.object_type == "ip_pool"]
    active_pools: list[tuple[FirewallObject, tuple[
        ipaddress.IPv4Address | ipaddress.IPv6Address,
        ipaddress.IPv4Address | ipaddress.IPv6Address
    ]]] = []

    for pool in pools:
        pool_range = _pool_range(pool)
        if pool_range is None:
            findings.append(Finding(
                finding_id=f"ippool-invalid:{pool.device_id}:{pool.vdom}:{pool.name}",
                tenant_id=pool.tenant_id,
                device_id=pool.device_id,
                analyzer="nat_inventory",
                severity="medium",
                title="IP Pool has missing or invalid address range",
                description=f"IP Pool {pool.name} does not contain one valid, ordered startip/endip pair.",
                remediation="Verify the IP Pool range and its address family in the FortiGate configuration.",
                evidence={"vdom": pool.vdom, "attributes": pool.attributes},
            ))
        else:
            active_pools.append((pool, pool_range))

    for index, (first, first_range) in enumerate(active_pools):
        for second, second_range in active_pools[index + 1:]:
            if (
                first.device_id == second.device_id
                and first.tenant_id == second.tenant_id
                and first.vdom == second.vdom
                and _ranges_overlap(first_range, second_range)
            ):
                findings.append(Finding(
                    finding_id=f"ippool-overlap:{first.device_id}:{first.vdom}:{first.name}:{second.name}",
                    tenant_id=first.tenant_id,
                    device_id=first.device_id,
                    analyzer="nat_inventory",
                    severity="medium",
                    title="IP Pool address ranges overlap",
                    description=f"IP Pools {first.name} and {second.name} contain overlapping address ranges.",
                    remediation="Review pool ownership and NAT design; overlapping pools may be intentional but require explicit validation.",
                    evidence={
                        "vdom": first.vdom,
                        "first_pool": first.name,
                        "first_range": [str(first_range[0]), str(first_range[1])],
                        "second_pool": second.name,
                        "second_range": [str(second_range[0]), str(second_range[1])],
                    },
                ))

    pool_keys = {
        (pool.device_id, pool.tenant_id, pool.vdom, pool.name)
        for pool in pools
    }
    central_rules = [
        item for item in objects if item.object_type == "central_snat_rule"
    ]
    seen_selectors: dict[
        tuple[str, str, str, tuple[tuple[str, ...], ...]], FirewallObject
    ] = {}

    for rule in central_rules:
        if _attribute(rule, "status") and _attribute(rule, "status")[0].lower() == "disable":
            continue
        for pool_name in _attribute(rule, "nat-ippool"):
            if pool_name.lower() in {"use-outgoing-interface-address", "use outgoing interface address"}:
                continue
            if (rule.device_id, rule.tenant_id, rule.vdom, pool_name) not in pool_keys:
                findings.append(Finding(
                    finding_id=f"central-snat-missing-pool:{rule.device_id}:{rule.vdom}:{rule.name}:{pool_name}",
                    tenant_id=rule.tenant_id,
                    device_id=rule.device_id,
                    rule_id=rule.name,
                    analyzer="central_snat_inventory",
                    severity="medium",
                    title="Central SNAT rule references a missing IP Pool",
                    description=f"Central SNAT rule {rule.name} references IP Pool {pool_name}, which was not found in the same VDOM.",
                    remediation="Verify the referenced IP Pool name and VDOM scope.",
                    evidence={"vdom": rule.vdom, "central_snat_rule": rule.name, "ip_pool": pool_name},
                ))

        selector = _central_selector(rule)
        if selector is None:
            continue
        key = (rule.device_id, rule.tenant_id, rule.vdom, selector)
        earlier = seen_selectors.get(key)
        if earlier is not None:
            findings.append(Finding(
                finding_id=f"central-snat-duplicate:{rule.device_id}:{rule.vdom}:{earlier.name}:{rule.name}",
                tenant_id=rule.tenant_id,
                device_id=rule.device_id,
                rule_id=rule.name,
                analyzer="central_snat_inventory",
                severity="medium",
                title="Central SNAT rules have identical explicit selectors",
                description=(
                    f"Central SNAT rules {earlier.name} and {rule.name} have identical "
                    "explicit interface, address, protocol and port selectors."
                ),
                remediation="Review rule order and intended NAT pool selection; verify FortiOS first-match behavior for this configuration.",
                evidence={
                    "vdom": rule.vdom,
                    "earlier_rule": earlier.name,
                    "later_rule": rule.name,
                    "selector": {key: list(value) for key, value in zip(
                        ("srcintf", "dstintf", "orig-addr", "dst-addr", "protocol", "src-port", "dst-port"),
                        selector,
                        strict=True,
                    )},
                },
            ))
        else:
            seen_selectors[key] = rule

    return findings
