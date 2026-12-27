from t_forticheck.analysis.canonicalization import (
    canonicalize_address_reference,
    canonicalize_service_reference,
)
from t_forticheck.analysis.object_resolution import ObjectResolver
from t_forticheck.analysis.shadowing import detect_shadowed_policies
from t_forticheck.models import Device, FirewallObject, PolicyRule, Vendor

DEVICE = Device(
    id="fg01", tenant_id="tenant-a", name="edge-fw",
    vendor=Vendor.FORTIGATE, management_address="192.0.2.1",
)


def address(name: str, subnet: str, vdom: str = "root") -> FirewallObject:
    ip, mask = subnet.split()
    return FirewallObject(
        device_id=DEVICE.id, tenant_id=DEVICE.tenant_id, vdom=vdom,
        object_type="address", name=name, attributes={"subnet": [ip, mask]},
    )


def service(name: str, port: str, protocol: str = "tcp") -> FirewallObject:
    return FirewallObject(
        device_id=DEVICE.id, tenant_id=DEVICE.tenant_id, object_type="service",
        name=name, attributes={f"{protocol}-portrange": [port]},
    )


def rule(
    policy_id: str, position: int, src: str, dst: str, service_name: str,
    *, vdom: str = "root", src_zone: str = "lan", dst_zone: str = "wan",
) -> PolicyRule:
    return PolicyRule(
        vendor=Vendor.FORTIGATE, device_id=DEVICE.id, tenant_id=DEVICE.tenant_id,
        policy_id=policy_id, vdom=vdom, position=position,
        source_zones=[src_zone], destination_zones=[dst_zone],
        sources=[src], destinations=[dst], services=[service_name], action="accept",
    )


def test_canonicalizes_ipv4_subnet_and_port_ranges() -> None:
    objects = [address("LAN", "10.10.0.0 255.255.0.0"), service("WEB", "80-90")]
    resolver = ObjectResolver(objects)
    addr = canonicalize_address_reference("LAN", resolver)
    svc = canonicalize_service_reference("WEB", resolver)
    assert addr.networks == frozenset({"10.10.0.0/16"})
    assert svc.entries == frozenset({("tcp", 80, 90)})


def test_detects_fully_shadowed_later_rule() -> None:
    objects = [
        address("LAN-WIDE", "10.10.0.0 255.255.0.0"),
        address("LAN-HOST", "10.10.10.10 255.255.255.255"),
        address("APP-NET", "192.0.2.0 255.255.255.0"),
        address("APP-HOST", "192.0.2.20 255.255.255.255"),
        service("WEB-WIDE", "80-443"),
        service("HTTPS-ONLY", "443"),
    ]
    rules = [
        rule("100", 1, "LAN-WIDE", "APP-NET", "WEB-WIDE"),
        rule("200", 2, "LAN-HOST", "APP-HOST", "HTTPS-ONLY"),
    ]
    findings = detect_shadowed_policies(rules, objects)
    assert len(findings) == 1
    assert findings[0].rule_id == "200"
    assert findings[0].evidence["earlier_policy_id"] == "100"


def test_does_not_flag_non_shadowed_service_or_address() -> None:
    objects = [
        address("LAN", "10.10.0.0 255.255.0.0"),
        address("REMOTE", "172.16.0.0 255.240.0.0"),
        service("HTTP-ONLY", "80"),
        service("SSH-ONLY", "22"),
    ]
    rules = [
        rule("100", 1, "LAN", "REMOTE", "HTTP-ONLY"),
        rule("200", 2, "LAN", "REMOTE", "SSH-ONLY"),
    ]
    assert detect_shadowed_policies(rules, objects) == []


def test_does_not_compare_across_vdoms() -> None:
    objects = [
        address("LAN", "10.10.0.0 255.255.0.0"),
        address("APP", "192.0.2.0 255.255.255.0"),
        service("WEB", "80-443"),
    ]
    rules = [
        rule("100", 1, "LAN", "APP", "WEB", vdom="root"),
        rule("200", 2, "LAN", "APP", "WEB", vdom="CUSTOMER_A"),
    ]
    assert detect_shadowed_policies(rules, objects) == []


def test_skips_dynamic_or_unresolved_address_objects() -> None:
    dynamic = FirewallObject(
        device_id=DEVICE.id, tenant_id=DEVICE.tenant_id, object_type="address",
        name="DYNAMIC", attributes={"type": ["dynamic"]},
    )
    rules = [
        rule("100", 1, "DYNAMIC", "all", "HTTPS"),
        rule("200", 2, "DYNAMIC", "all", "HTTPS"),
    ]
    assert detect_shadowed_policies(rules, [dynamic]) == []


def test_universal_address_covers_specific_prefix() -> None:
    resolver = ObjectResolver([])
    assert canonicalize_address_reference("all", resolver).universal
