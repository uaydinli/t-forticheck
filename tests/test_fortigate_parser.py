import pytest

from t_forticheck.models import Device, Vendor
from t_forticheck.parsers.fortigate import FortiGateParseError, parse_firewall_policies

DEVICE = Device(
    id="fg01",
    tenant_id="tenant-a",
    name="edge-fw",
    vendor=Vendor.FORTIGATE,
    management_address="192.0.2.1",
)


def test_parse_policy_fields_and_order() -> None:
    config = '''config firewall policy
 edit 100
  set name "web inbound"
  set srcintf "wan1"
  set dstintf "dmz"
  set srcaddr "all"
  set dstaddr "web-vip"
  set action accept
  set schedule "always"
  set service "HTTPS" "HTTP"
  set logtraffic all
  set nat enable
 next
 edit 200
  set srcintf "lan"
  set dstintf "wan1"
  set srcaddr "corp-net"
  set dstaddr "all"
  set action accept
  set status disable
 next
end
'''
    rules = parse_firewall_policies(config, DEVICE)
    assert len(rules) == 2
    assert rules[0].policy_id == "100"
    assert rules[0].name == "web inbound"
    assert rules[0].services == ["HTTPS", "HTTP"]
    assert rules[0].nat is True
    assert rules[0].logging is True
    assert rules[0].position == 1
    assert rules[1].enabled is False


def test_parses_policies_in_multiple_vdoms() -> None:
    config = '''config vdom
 edit root
  config firewall policy
   edit 1
    set srcaddr "all"
    set dstaddr "all"
    set action accept
   next
  end
end
config vdom
 edit CUSTOMER_A
  config firewall policy
   edit 2
    set srcaddr "LAN"
    set dstaddr "WAN"
    set action accept
   next
  end
end
'''
    rules = parse_firewall_policies(config, DEVICE)
    assert [(rule.policy_id, rule.vdom) for rule in rules] == [
        ("1", "root"), ("2", "CUSTOMER_A")
    ]
    assert [rule.position for rule in rules] == [1, 1]


def test_ignores_non_policy_sections() -> None:
    rules = parse_firewall_policies(
        "config system global\n set hostname fw01\nend", DEVICE
    )
    assert rules == []


def test_rejects_wrong_vendor() -> None:
    other = DEVICE.model_copy(update={"vendor": Vendor.CISCO})
    with pytest.raises(FortiGateParseError):
        parse_firewall_policies("config firewall policy\nend", other)


def test_rejects_invalid_quotes() -> None:
    with pytest.raises(FortiGateParseError):
        parse_firewall_policies(
            'config firewall policy\n edit 1\n set name "bad\nend', DEVICE
        )
