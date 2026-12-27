from pathlib import Path

from t_forticheck.analysis.nat import analyze_nat_inventory, analyze_vip_exposure
from t_forticheck.models import Device, FirewallObject, PolicyRule, Vendor
from t_forticheck.parsers.fortigate_objects import parse_firewall_objects

DEVICE = Device(
    id="fg01", tenant_id="tenant-a", name="edge-fw",
    vendor=Vendor.FORTIGATE, management_address="192.0.2.1",
)
FIXTURE = Path(__file__).parent / "fixtures" / "fortigate_nat.conf"


def test_parses_vip_vip_group_ip_pool_and_central_snat() -> None:
    objects = parse_firewall_objects(FIXTURE.read_text(encoding="utf-8"), DEVICE)
    by_type = {kind: [obj for obj in objects if obj.object_type == kind]
               for kind in {item.object_type for item in objects}}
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


def test_detects_overlapping_ip_pools_and_missing_central_snat_pool() -> None:
    objects = [
        FirewallObject(
            device_id="fg01", tenant_id="tenant-a", object_type="ip_pool", name="POOL-A",
            attributes={"startip": ["198.51.100.10"], "endip": ["198.51.100.20"]},
        ),
        FirewallObject(
            device_id="fg01", tenant_id="tenant-a", object_type="ip_pool", name="POOL-B",
            attributes={"startip": ["198.51.100.20"], "endip": ["198.51.100.30"]},
        ),
        FirewallObject(
            device_id="fg01", tenant_id="tenant-a", object_type="central_snat_rule", name="10",
            attributes={"nat-ippool": ["POOL-MISSING"]},
        ),
    ]
    findings = analyze_nat_inventory(objects)
    assert {item.analyzer for item in findings} == {"nat_inventory", "central_snat_inventory"}
    assert any(item.title == "IP Pool address ranges overlap" for item in findings)
    assert any(item.title == "Central SNAT rule references a missing IP Pool" for item in findings)


def test_duplicate_central_snat_selector_is_reported_conservatively() -> None:
    selector = {
        "srcintf": ["lan"], "dstintf": ["wan1"], "orig-addr": ["all"],
        "dst-addr": ["all"], "protocol": ["6"], "src-port": ["0-65535"],
        "dst-port": ["443"],
    }
    objects = [
        FirewallObject(
            device_id="fg01", tenant_id="tenant-a", object_type="ip_pool", name="POOL-A",
            attributes={"startip": ["198.51.100.10"], "endip": ["198.51.100.10"]},
        ),
        FirewallObject(
            device_id="fg01", tenant_id="tenant-a", object_type="ip_pool", name="POOL-B",
            attributes={"startip": ["198.51.100.20"], "endip": ["198.51.100.20"]},
        ),
        FirewallObject(
            device_id="fg01", tenant_id="tenant-a", object_type="central_snat_rule",
            name="1", attributes={**selector, "nat-ippool": ["POOL-A"]},
        ),
        FirewallObject(
            device_id="fg01", tenant_id="tenant-a", object_type="central_snat_rule",
            name="2", attributes={**selector, "nat-ippool": ["POOL-B"]},
        ),
    ]
    findings = analyze_nat_inventory(objects)
    assert len(findings) == 1
    assert findings[0].analyzer == "central_snat_inventory"
    assert findings[0].rule_id == "2"


def test_invalid_ip_pool_range_is_reported() -> None:
    pool = FirewallObject(
        device_id="fg01", tenant_id="tenant-a", object_type="ip_pool", name="BAD",
        attributes={"startip": ["198.51.100.20"], "endip": ["198.51.100.10"]},
    )
    findings = analyze_nat_inventory([pool])
    assert len(findings) == 1
    assert findings[0].severity == "medium"
