from pathlib import Path

import pytest

from t_forticheck.analysis.object_resolution import ObjectResolver
from t_forticheck.models import Device, Vendor
from t_forticheck.parsers.fortigate_objects import (
    FortiGateObjectParseError,
    parse_firewall_objects,
)

DEVICE = Device(
    id="fg01",
    tenant_id="tenant-a",
    name="edge-fw",
    vendor=Vendor.FORTIGATE,
    management_address="192.0.2.1",
)
FIXTURE = Path(__file__).parent / "fixtures" / "fortigate_objects.conf"


def test_parses_address_groups_services_and_vdoms() -> None:
    objects = parse_firewall_objects(FIXTURE.read_text(encoding="utf-8"), DEVICE)
    assert len(objects) == 9
    assert {item.object_type for item in objects} == {
        "address", "address_group", "service", "service_group"
    }
    web = next(item for item in objects if item.name == "RFC5737-WEB")
    assert web.attributes["subnet"] == ["192.0.2.10", "255.255.255.255"]
    group = next(item for item in objects if item.name == "WEB-SOURCES")
    assert group.members == ["RFC5737-WEB", "RFC5737-NET"]
    tenant = next(item for item in objects if item.name == "TENANT-HOST")
    assert tenant.vdom == "TENANT_A"


def test_resolves_nested_address_group_and_reports_cycle() -> None:
    objects = parse_firewall_objects(FIXTURE.read_text(encoding="utf-8"), DEVICE)
    resolver = ObjectResolver(objects)
    resolved = resolver.resolve("WEB-SOURCES")
    assert {item.name for item in resolved.resolved} == {"RFC5737-WEB", "RFC5737-NET"}
    cycle = resolver.resolve("CYCLE-A")
    assert cycle.cycles == [["CYCLE-A", "CYCLE-B", "CYCLE-A"]]


def test_reports_missing_group_member() -> None:
    objects = parse_firewall_objects(
        'config firewall addrgrp\n edit "BROKEN"\n set member "MISSING"\n next\nend',
        DEVICE,
    )
    result = ObjectResolver(objects).resolve("BROKEN")
    assert result.unresolved == ["MISSING"]


def test_rejects_wrong_vendor() -> None:
    other = DEVICE.model_copy(update={"vendor": Vendor.CISCO})
    with pytest.raises(FortiGateObjectParseError):
        parse_firewall_objects("config firewall address\nend", other)


def test_multiline_script_does_not_create_fake_objects() -> None:
    config = '''config system automation-action
 edit "sample"
  set script "config firewall address
 edit FAKE
 set subnet 10.0.0.1 255.255.255.255
 end"
 next
end
config firewall address
 edit REAL
 set subnet 192.0.2.2 255.255.255.255
 next
end
'''
    objects = parse_firewall_objects(config, DEVICE)
    assert [item.name for item in objects] == ["REAL"]
