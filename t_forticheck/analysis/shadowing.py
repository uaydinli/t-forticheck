"""Conservative, order-aware policy shadowing detection."""
from __future__ import annotations

from t_forticheck.analysis.canonicalization import (
    address_scope_covers,
    canonicalize_address_reference,
    canonicalize_service_reference,
    service_scope_covers,
)
from t_forticheck.analysis.object_resolution import ObjectResolver
from t_forticheck.models import Finding, FirewallObject, PolicyRule


def _zone_scope_covers(covering: list[str], covered: list[str]) -> bool:
    if not covering or not covered:
        return False
    parent = {item.lower() for item in covering}
    child = {item.lower() for item in covered}
    if parent & {"any", "all"}:
        return True
    if child & {"any", "all"}:
        return False
    return child.issubset(parent)


def _address_list_covers(
    covering: list[str], covered: list[str], resolver: ObjectResolver, vdom: str
) -> bool:
    if not covering or not covered:
        return False
    parent = [
        canonicalize_address_reference(value, resolver, vdom) for value in covering
    ]
    child = [
        canonicalize_address_reference(value, resolver, vdom) for value in covered
    ]
    if any(not item.supported for item in parent + child):
        return False
    if any(item.universal for item in parent):
        return True
    if any(item.universal for item in child):
        return False
    parent_networks = set().union(*(item.networks for item in parent))
    child_networks = set().union(*(item.networks for item in child))
    from t_forticheck.analysis.canonicalization import CanonicalAddress

    return address_scope_covers(
        CanonicalAddress(frozenset(parent_networks), supported=True),
        CanonicalAddress(frozenset(child_networks), supported=True),
    )


def _service_list_covers(
    covering: list[str], covered: list[str], resolver: ObjectResolver, vdom: str
) -> bool:
    if not covering or not covered:
        return False
    parent = [
        canonicalize_service_reference(value, resolver, vdom) for value in covering
    ]
    child = [
        canonicalize_service_reference(value, resolver, vdom) for value in covered
    ]
    if any(not item.supported for item in parent + child):
        return False
    if any(item.universal for item in parent):
        return True
    if any(item.universal for item in child):
        return False
    from t_forticheck.analysis.canonicalization import CanonicalService

    parent_entries = set().union(*(item.entries for item in parent))
    child_entries = set().union(*(item.entries for item in child))
    return service_scope_covers(
        CanonicalService(frozenset(parent_entries), supported=True),
        CanonicalService(frozenset(child_entries), supported=True),
    )


def _shadows(earlier: PolicyRule, later: PolicyRule, resolver: ObjectResolver) -> bool:
    if earlier.vdom != later.vdom or earlier.device_id != later.device_id:
        return False
    if earlier.position is None or later.position is None:
        return False
    if earlier.position >= later.position:
        return False
    return (
        _zone_scope_covers(earlier.source_zones, later.source_zones)
        and _zone_scope_covers(earlier.destination_zones, later.destination_zones)
        and _address_list_covers(earlier.sources, later.sources, resolver, later.vdom)
        and _address_list_covers(
            earlier.destinations, later.destinations, resolver, later.vdom
        )
        and _service_list_covers(earlier.services, later.services, resolver, later.vdom)
    )


def detect_shadowed_policies(
    rules: list[PolicyRule], objects: list[FirewallObject]
) -> list[Finding]:
    """Flag later policies wholly covered by an earlier enabled policy.

    Unsupported/dynamic objects, unresolved names, missing match dimensions and
    cross-VDOM comparisons are skipped to avoid false-positive shadow findings.
    """
    resolver = ObjectResolver(objects)
    ordered = sorted(
        (rule for rule in rules if rule.enabled),
        key=lambda rule: (rule.vdom, rule.position if rule.position is not None else 2**31),
    )
    findings: list[Finding] = []
    for index, later in enumerate(ordered):
        for earlier in ordered[:index]:
            if not _shadows(earlier, later, resolver):
                continue
            findings.append(Finding(
                finding_id=(
                    f"shadowed:{later.device_id}:{later.vdom}:"
                    f"{later.policy_id}:{earlier.policy_id}"
                ),
                tenant_id=later.tenant_id,
                device_id=later.device_id,
                rule_id=later.policy_id,
                analyzer="policy_shadowing",
                severity="medium",
                title="Policy fully shadowed by an earlier rule",
                description=(
                    f"Policy {later.policy_id} is fully covered by earlier policy "
                    f"{earlier.policy_id} in VDOM {later.vdom}; traffic matching the "
                    "later rule is already matched by the earlier rule."
                ),
                remediation=(
                    "Validate intended policy order and business ownership; remove or "
                    "narrow the later rule only after change approval."
                ),
                evidence={
                    "earlier_policy_id": earlier.policy_id,
                    "later_policy_id": later.policy_id,
                    "vdom": later.vdom,
                    "earlier_action": earlier.action,
                    "later_action": later.action,
                    "earlier_position": earlier.position,
                    "later_position": later.position,
                },
            ))
            break
    return findings
