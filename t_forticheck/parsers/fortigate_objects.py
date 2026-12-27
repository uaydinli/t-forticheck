"""Read-only parser for FortiGate address and service objects.

Supports firewall address/address6, addrgrp/addr6grp, service custom and service
group blocks. It preserves vendor-native attributes and VDOM scope; it does not
infer defaults or resolve dynamic/FQDN objects into IP networks.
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
}


class FortiGateObjectParseError(ValueError):
    """Malformed FortiGate object configuration."""


def _command_stream(lines: Iterable[str]) -> Iterable[tuple[int, list[str]]]:
    multiline = False
    for number, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        quote_count = len(re.findall(r'(?<!\\)"', line))
        if multiline:
            if quote_count % 2:
                multiline = False
            continue
        if quote_count % 2:
            multiline = True
            continue
        try:
            tokens = shlex.split(line, comments=False, posix=True)
        except ValueError as exc:
            raise FortiGateObjectParseError(
                f"Invalid quoting at line {number}"
            ) from exc
        if tokens:
            yield number, tokens


def _parse_section(
    lines: list[str], start: int, object_type: str, device: Device, vdom: str
) -> tuple[list[FirewallObject], int]:
    depth = 1
    current_name: str | None = None
    attributes: dict[str, list[str]] = {}
    members: list[str] = []
    result: list[FirewallObject] = []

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

    multiline = False
    for index in range(start, len(lines)):
        line = lines[index].strip()
        if not line or line.startswith("#"):
            continue
        quote_count = len(re.findall(r'(?<!\\)"', line))
        if multiline:
            if quote_count % 2:
                multiline = False
            continue
        if quote_count % 2:
            multiline = True
            continue
        try:
            tokens = shlex.split(line, comments=False, posix=True)
        except ValueError as exc:
            raise FortiGateObjectParseError(
                f"Invalid quoting in object section near line {index + 1}"
            ) from exc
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
    """Parse supported firewall objects from a full FortiOS text backup."""
    if device.vendor != Vendor.FORTIGATE:
        raise FortiGateObjectParseError("FortiGate parser requires a FortiGate device.")

    lines = config_text.splitlines()
    result: list[FirewallObject] = []
    scope: list[str] = []
    current_vdom = "root"
    multiline = False

    for index, raw in enumerate(lines):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        quote_count = len(re.findall(r'(?<!\\)"', line))
        if multiline:
            if quote_count % 2:
                multiline = False
            continue
        if quote_count % 2:
            multiline = True
            continue
        try:
            tokens = shlex.split(line, comments=False, posix=True)
        except ValueError as exc:
            raise FortiGateObjectParseError(
                f"Invalid quoting at line {index + 1}"
            ) from exc
        if not tokens:
            continue

        key = tuple(tokens)
        if key in _OBJECT_SECTIONS:
            objects, end_index = _parse_section(
                lines, index + 1, _OBJECT_SECTIONS[key], device, current_vdom
            )
            result.extend(objects)
            index = end_index
            # The outer scan is index-based below; use a sentinel in consumed lines.
            for consumed in range(index - (end_index - index), end_index + 1):
                pass
            continue

        if tokens[0] == "config":
            scope.append(" ".join(tokens))
        elif tokens[0] == "edit" and scope == ["config vdom"]:
            if len(tokens) == 2:
                current_vdom = tokens[1]
            scope.append("edit")
        elif tokens[0] == "next":
            if scope and scope[-1] == "edit":
                scope.pop()
                if scope == ["config vdom"]:
                    current_vdom = "root"
        elif tokens[0] == "end":
            if scope:
                scope.pop()
            if not scope:
                current_vdom = "root"

    return result


def parse_firewall_objects_from_lines(
    lines: Iterable[str], device: Device
) -> list[FirewallObject]:
    return parse_firewall_objects("\n".join(lines), device)
