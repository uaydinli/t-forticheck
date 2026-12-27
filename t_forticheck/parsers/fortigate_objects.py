"""Read-only parser for FortiGate address, service and NAT objects.

Values remain vendor-native. Dynamic/FQDN NAT semantics are not inferred.
"""
from __future__ import annotations

import re
import shlex
from collections.abc import Iterable

from t_forticheck.models import Device, FirewallObject, Vendor


_OBJECT_SECTIONS = {
    ("config", "firewall", "address"): "address",
    ("config", "firewall", "address6"): "address6",
    ("config", "firewall", "addrgrp"): "address_group",
    ("config", "firewall", "addr6grp"): "address6_group",
    ("config", "firewall", "service", "custom"): "service",
    ("config", "firewall", "service", "group"): "service_group",
    ("config", "firewall", "vip"): "virtual_ip",
    ("config", "firewall", "vipgrp"): "virtual_ip_group",
    ("config", "firewall", "ippool"): "ip_pool",
    ("config", "firewall", "central-snat-map"): "central_snat_rule",
}


class FortiGateObjectParseError(ValueError):
    """Malformed FortiGate object configuration."""


def _is_multiline_quote(line: str) -> bool:
    return len(re.findall(r'(?<!\\)"', line)) % 2 == 1


def _tokens(line: str, number: int) -> list[str]:
    try:
        return shlex.split(line, comments=False, posix=True)
    except ValueError as exc:
        raise FortiGateObjectParseError(f"Invalid quoting at line {number}") from exc


def _parse_section(
    lines: list[str], start: int, object_type: str, device: Device, vdom: str
) -> tuple[list[FirewallObject], int]:
    depth = 1
    current_name: str | None = None
    attributes: dict[str, list[str]] = {}
    members: list[str] = []
    result: list[FirewallObject] = []
    multiline = False

    def finish() -> None:
        nonlocal current_name, attributes, members
        if current_name is None:
            return
        result.append(FirewallObject(
            device_id=device.id,
            tenant_id=device.tenant_id,
            vdom=vdom,
            object_type=object_type,
            name=current_name,
            attributes=attributes,
            members=members,
            raw_ref=f"config firewall {object_type}/edit {current_name}",
        ))
        current_name = None
        attributes = {}
        members = []

    for index in range(start, len(lines)):
        line = lines[index].strip()
        if not line or line.startswith("#"):
            continue
        if multiline:
            if _is_multiline_quote(line):
                multiline = False
            continue
        if _is_multiline_quote(line):
            multiline = True
            continue
        tokens = _tokens(line, index + 1)
        if not tokens:
            continue
        if tokens[0] == "config":
            depth += 1
        elif tokens[0] == "end":
            depth -= 1
            if depth == 0:
                finish()
                return result, index
        elif tokens[0] == "edit" and depth == 1:
            finish()
            if len(tokens) != 2:
                raise FortiGateObjectParseError(
                    f"Invalid object edit statement at line {index + 1}"
                )
            current_name = tokens[1]
        elif tokens[0] == "next" and depth == 1:
            finish()
        elif current_name is not None and depth == 1:
            if tokens[0] == "set" and len(tokens) >= 3:
                attributes[tokens[1]] = tokens[2:]
                if tokens[1] == "member":
                    members = tokens[2:]
            elif tokens[0] == "append" and len(tokens) >= 3 and tokens[1] == "member":
                members.extend(tokens[2:])
            elif tokens[0] == "unselect" and len(tokens) >= 3 and tokens[1] == "member":
                removed = set(tokens[2:])
                members = [member for member in members if member not in removed]
    raise FortiGateObjectParseError("Unterminated FortiGate object section")


def parse_firewall_objects(config_text: str, device: Device) -> list[FirewallObject]:
    """Parse supported firewall and NAT objects from a full FortiOS text backup."""
    if device.vendor != Vendor.FORTIGATE:
        raise FortiGateObjectParseError("FortiGate parser requires a FortiGate device.")

    lines = config_text.splitlines()
    result: list[FirewallObject] = []
    scope: list[str] = []
    vdom_scope_depth: int | None = None
    current_vdom = "root"
    multiline = False
    index = 0

    while index < len(lines):
        line = lines[index].strip()
        number = index + 1
        index += 1
        if not line or line.startswith("#"):
            continue
        if multiline:
            if _is_multiline_quote(line):
                multiline = False
            continue
        if _is_multiline_quote(line):
            multiline = True
            continue
        tokens = _tokens(line, number)
        if not tokens:
            continue

        object_type = _OBJECT_SECTIONS.get(tuple(tokens))
        if object_type is not None:
            objects, end_index = _parse_section(
                lines, index, object_type, device, current_vdom
            )
            result.extend(objects)
            index = end_index + 1
            continue

        if tokens[0] == "config":
            scope.append(" ".join(tokens))
            if tokens == ["config", "vdom"]:
                vdom_scope_depth = len(scope)
                current_vdom = "root"
        elif tokens[0] == "edit" and vdom_scope_depth == len(scope):
            if len(tokens) == 2:
                current_vdom = tokens[1]
        elif tokens[0] == "next":
            if vdom_scope_depth == len(scope):
                current_vdom = "root"
        elif tokens[0] == "end":
            if scope and scope[-1].startswith("config "):
                scope.pop()
            if vdom_scope_depth is not None and len(scope) < vdom_scope_depth:
                vdom_scope_depth = None
                current_vdom = "root"

    return result


def parse_firewall_objects_from_lines(
    lines: Iterable[str], device: Device
) -> list[FirewallObject]:
    return parse_firewall_objects("\n".join(lines), device)
