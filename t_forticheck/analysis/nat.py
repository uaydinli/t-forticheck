"""Conservative FortiGate VIP/NAT inventory and exposure analysis."""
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
