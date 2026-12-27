"""Conservative canonicalization of FortiGate address and service references."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Iterable

from t_forticheck.analysis.object_resolution import ObjectResolver
from t_forticheck.models import FirewallObject


@dataclass(frozen=True)
class CanonicalAddress:
    networks: frozenset[str] = frozenset()
    universal: bool = False
    supported: bool = False
    reason: str | None = None


@dataclass(frozen=True)
class CanonicalService:
    entries: frozenset[tuple[str, int, int]] = frozenset()
    universal: bool = False
    supported: bool = False
    reason: str | None = None


def _network_from_subnet(address: str, mask: str | None = None) -> str | None:
    try:
        value = f"{address}/{mask}" if mask and "/" not in address else address
        return str(ipaddress.ip_network(value, strict=False))
    except ValueError:
        return None


def _canonicalize_address_object(item: FirewallObject) -> CanonicalAddress:
    attrs = item.attributes
    if "subnet" in attrs and attrs["subnet"]:
        values = attrs["subnet"]
        network = _network_from_subnet(values[0], values[1] if len(values) > 1 else None)
        if network:
            return CanonicalAddress(frozenset({network}), supported=True)
        return CanonicalAddress(reason=f"Invalid subnet on {item.name}")
    if "ip6" in attrs and attrs["ip6"]:
        network = _network_from_subnet(attrs["ip6"][0])
        if network:
            return CanonicalAddress(frozenset({network}), supported=True)
        return CanonicalAddress(reason=f"Invalid IPv6 prefix on {item.name}")
    if "start-ip" in attrs and "end-ip" in attrs:
        try:
            start = ipaddress.ip_address(attrs["start-ip"][0])
            end = ipaddress.ip_address(attrs["end-ip"][0])
            if start.version != end.version or int(start) > int(end):
                raise ValueError
            networks = tuple(
                str(network)
                for network in ipaddress.summarize_address_range(start, end)
            )
            return CanonicalAddress(frozenset(networks), supported=True)
        except (ValueError, IndexError):
            return CanonicalAddress(reason=f"Invalid IP range on {item.name}")
    return CanonicalAddress(
        reason=f"Unsupported or dynamic address object type: {item.name}"
    )


def canonicalize_address_reference(
    reference: str, resolver: ObjectResolver, vdom: str = "root"
) -> CanonicalAddress:
    """Resolve a policy address reference; unsupported objects remain explicitly unknown."""
    if reference.strip().lower() in {"all", "any", "0.0.0.0/0", "::/0"}:
        return CanonicalAddress(universal=True, supported=True)
    try:
        literal = ipaddress.ip_network(reference, strict=False)
        return CanonicalAddress(frozenset({str(literal)}), supported=True)
    except ValueError:
        pass

    resolved = resolver.resolve(reference, vdom, "address")
    if not resolved.resolved and not resolved.cycles and not resolved.unresolved:
        resolved = resolver.resolve(reference, vdom, "address6")
    if resolved.cycles:
        return CanonicalAddress(reason=f"Circular address group: {resolved.cycles}")
    if resolved.unresolved:
        return CanonicalAddress(reason=f"Unresolved address reference: {resolved.unresolved}")
    if not resolved.resolved:
        return CanonicalAddress(reason=f"Unknown address reference: {reference}")

    networks: set[str] = set()
    for item in resolved.resolved:
        canonical = _canonicalize_address_object(item)
        if not canonical.supported:
            return canonical
        networks.update(canonical.networks)
    return CanonicalAddress(frozenset(networks), supported=bool(networks))


def _parse_port_range(value: str) -> tuple[int, int] | None:
    try:
        if "-" in value:
            start_text, end_text = value.split("-", maxsplit=1)
            start, end = int(start_text), int(end_text)
        else:
            start = end = int(value)
        if not 0 <= start <= end <= 65535:
            return None
        return start, end
    except ValueError:
        return None


def _service_object_entries(item: FirewallObject) -> CanonicalService:
    entries: set[tuple[str, int, int]] = set()
    for attribute, protocol in (
        ("tcp-portrange", "tcp"),
        ("udp-portrange", "udp"),
        ("sctp-portrange", "sctp"),
    ):
        for value in item.attributes.get(attribute, []):
            parsed = _parse_port_range(value)
            if parsed is None:
                return CanonicalService(reason=f"Unsupported port range {value!r}")
            entries.add((protocol, parsed[0], parsed[1]))
    if entries:
        return CanonicalService(frozenset(entries), supported=True)
    if "protocol" in item.attributes and item.attributes["protocol"]:
        protocol = item.attributes["protocol"][0].lower()
        if protocol in {"icmp", "icmp6"}:
            return CanonicalService(frozenset({(protocol, 0, 65535)}), supported=True)
    return CanonicalService(reason=f"Unsupported service object: {item.name}")


_BUILTIN_SERVICES: dict[str, set[tuple[str, int, int]]] = {
    "http": {("tcp", 80, 80)},
    "https": {("tcp", 443, 443)},
    "ssh": {("tcp", 22, 22)},
    "telnet": {("tcp", 23, 23)},
    "ftp": {("tcp", 21, 21)},
    "ftp-data": {("tcp", 20, 20)},
    "dns": {("tcp", 53, 53), ("udp", 53, 53)},
    "ntp": {("udp", 123, 123)},
    "snmp": {("udp", 161, 161)},
    "snmptrap": {("udp", 162, 162)},
    "smtp": {("tcp", 25, 25)},
    "submission": {("tcp", 587, 587)},
    "pop3": {("tcp", 110, 110)},
    "imap": {("tcp", 143, 143)},
    "ldap": {("tcp", 389, 389), ("udp", 389, 389)},
    "ldaps": {("tcp", 636, 636)},
    "rdp": {("tcp", 3389, 3389), ("udp", 3389, 3389)},
    "ping": {("icmp", 0, 65535), ("icmp6", 0, 65535)},
}


def canonicalize_service_reference(
    reference: str, resolver: ObjectResolver, vdom: str = "root"
) -> CanonicalService:
    """Resolve a service reference; only known built-ins and static port objects are modeled."""
    name = reference.strip().lower()
    if name in {"all", "any"}:
        return CanonicalService(universal=True, supported=True)
    if name in _BUILTIN_SERVICES:
        return CanonicalService(frozenset(_BUILTIN_SERVICES[name]), supported=True)

    resolved = resolver.resolve(reference, vdom, "service")
    if resolved.cycles:
        return CanonicalService(reason=f"Circular service group: {resolved.cycles}")
    if resolved.unresolved:
        return CanonicalService(reason=f"Unresolved service reference: {resolved.unresolved}")
    if not resolved.resolved:
        return CanonicalService(reason=f"Unknown service reference: {reference}")

    entries: set[tuple[str, int, int]] = set()
    for item in resolved.resolved:
        canonical = _service_object_entries(item)
        if not canonical.supported:
            return canonical
        entries.update(canonical.entries)
    return CanonicalService(frozenset(entries), supported=bool(entries))


def _network_is_subnet(
    child: ipaddress.IPv4Network | ipaddress.IPv6Network,
    parent: ipaddress.IPv4Network | ipaddress.IPv6Network,
) -> bool:
    if isinstance(child, ipaddress.IPv4Network) and isinstance(parent, ipaddress.IPv4Network):
        return child.subnet_of(parent)
    if isinstance(child, ipaddress.IPv6Network) and isinstance(parent, ipaddress.IPv6Network):
        return child.subnet_of(parent)
    return False


def _covered_networks(covering: Iterable[str], covered: Iterable[str]) -> bool:
    try:
        parents = [ipaddress.ip_network(value) for value in covering]
        children = [ipaddress.ip_network(value) for value in covered]
    except ValueError:
        return False
    if not children:
        return False
    return all(
        any(_network_is_subnet(child, parent) for parent in parents)
        for child in children
    )


def address_scope_covers(covering: CanonicalAddress, covered: CanonicalAddress) -> bool:
    if not covering.supported or not covered.supported:
        return False
    if covering.universal:
        return True
    if covered.universal:
        return covering.universal
    return _covered_networks(covering.networks, covered.networks)


def service_scope_covers(covering: CanonicalService, covered: CanonicalService) -> bool:
    if not covering.supported or not covered.supported:
        return False
    if covering.universal:
        return True
    if covered.universal:
        return covering.universal
    if not covered.entries:
        return False
    for protocol, start, end in covered.entries:
        if not any(
            parent_protocol == protocol and parent_start <= start and parent_end >= end
            for parent_protocol, parent_start, parent_end in covering.entries
        ):
            return False
    return True
