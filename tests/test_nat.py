from pathlib import Path

from t_forticheck.analysis.nat import analyze_vip_exposure
from t_forticheck.models import Device, PolicyRule, Vendor
from t_forticheck.parsers.fortigate_objects import parse_firewall_objects

DEVICE = Device(
    id="fg01", tenant_id="tenant-a", name="edge-fw",
    vendor=Vendor.FORTIGATE, management_address="192.0.2.1",
)
FIXTURE = Path(__file__).parent / "fixtures" / "fortigate_nat.conf"


def test_parses_vip_vip_group_ip_pool_and_central_snat() -> None:
    objects = parse_firewall_objects(FIXTURE.read_text(encoding="utf-8"), DEVICE)
    by_type = {item.object_type: [obj for obj in objects if obj.object_type == item.object_type]
               for item in objects}
    assert by_type["virtual_ip"][0].attributes["mappedip"] == ["10.10.10.10"]
    assert by_type["virtual_ip"][0].attributes["extport"] == ["443"]
    assert by_type["virtual_ip_group"][0].members == ["VIP-WEB"]
    assert by_type["ip_pool"][0].attributes["startip"] == ["198.51.100.10"]
    assert by_type["central_snat_rule"][0].attributes["nat-ippool"] == ["SNAT-POOL"]


def test_flags_vip_with_unrestricted_source_policy() -> None:
    objects = parse_firewall_objects(FIXTURE.read_text(encoding="utf-8"), DEVICE)
    rule = PolicyRule(
        vendor=Vendor.FORTIGATE, device_id="fg01", tenant_id="tenant-a",
        policy_id="10", vdom="root", source_zones=["wan1"], destination_zones=["dmz"],
        sources=["all"], destinations=["VIP-WEB"], services=["HTTPS"], action="accept",
    )
    findings = analyze_vip_exposure([rule], objects)
    assert len(findings) == 1
    assert findings[0].analyzer == "vip_exposure"
    assert findings[0].severity == "high"


def test_unreferenced_static_vip_is_inventory_finding() -> None:
    objects = parse_firewall_objects(FIXTURE.read_text(encoding="utf-8"), DEVICE)
    findings = analyze_vip_exposure([], objects)
    assert len(findings) == 1
    assert findings[0].analyzer == "vip_inventory"


def test_disabled_or_cross_vdom_policy_does_not_expose_vip() -> None:
    objects = parse_firewall_objects(FIXTURE.read_text(encoding="utf-8"), DEVICE)
    disabled = PolicyRule(
        vendor=Vendor.FORTIGATE, device_id="fg01", tenant_id="tenant-a",
        policy_id="10", enabled=False, sources=["all"], destinations=["VIP-WEB"], action="accept",
    )
    findings = analyze_vip_exposure([disabled], objects)
    assert findings[0].analyzer == "vip_inventory"
