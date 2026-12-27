"""Offline parser for FortiGate CLI configuration exports."""
from __future__ import annotations

import re
import shlex
from collections.abc import Iterable

from t_forticheck.models import Device, PolicyRule, Vendor


class FortiGateParseError(ValueError):
    """Malformed or unsupported FortiGate configuration input."""


def _line_tokens(line: str, number: int) -> list[str]:
    try:
        return shlex.split(line, comments=False, posix=True)
    except ValueError as exc:
        raise FortiGateParseError(f"Invalid quoting at configuration line {number}") from exc


def _is_multiline_quote(line: str) -> bool:
    return len(re.findall(r'(?<!\\)"', line)) % 2 == 1


def _parse_policy_section(
    lines: list[str], start: int, device: Device, vdom: str, offset: int
) -> tuple[list[PolicyRule], int]:
    current_id: str | None = None
    current: dict[str, list[str]] = {}
    parsed: list[PolicyRule] = []
    multiline = False

    def finish() -> None:
        nonlocal current_id, current
        if current_id is None:
            return

        def values(key: str) -> list[str]:
            return current.get(key, [])

        action = (values("action") or ["unknown"])[0].lower()
        status = (values("status") or ["enable"])[0].lower()
        parsed.append(PolicyRule(
            vendor=Vendor.FORTIGATE,
            device_id=device.id,
            tenant_id=device.tenant_id,
            policy_id=current_id,
            name=values("name")[0] if values("name") else None,
            vdom=vdom,
            source_zones=values("srcintf"),
            destination_zones=values("dstintf"),
            sources=values("srcaddr"),
            destinations=values("dstaddr"),
            services=values("service"),
            action=action,
            enabled=status != "disable",
            logging=(values("logtraffic") or [""])[0].lower() not in {"", "disable"},
            nat=(values("nat") or ["disable"])[0].lower() == "enable",
            position=offset + len(parsed) + 1,
            raw_ref=f"config vdom/{vdom}/firewall policy/edit {current_id}",
        ))
        current_id = None
        current = {}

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
        tokens = _line_tokens(line, index + 1)
        if not tokens:
            continue
        if tokens[0] == "edit":
            finish()
            if len(tokens) != 2:
                raise FortiGateParseError(f"Invalid policy edit statement at line {index + 1}")
            current_id = tokens[1]
        elif tokens[0] == "set" and current_id is not None:
            if len(tokens) < 3:
                raise FortiGateParseError(f"Invalid set statement at line {index + 1}")
            current[tokens[1]] = tokens[2:]
        elif tokens[0] == "unset" and current_id is not None and len(tokens) == 2:
            current.pop(tokens[1], None)
        elif tokens[0] == "next":
            finish()
        elif tokens[0] == "end":
            finish()
            return parsed, index
    raise FortiGateParseError("Unterminated config firewall policy section")


def parse_firewall_policies(config_text: str, device: Device) -> list[PolicyRule]:
    """Parse policy blocks across root and named VDOMs in a full FortiOS backup."""
    if device.vendor != Vendor.FORTIGATE:
        raise FortiGateParseError("FortiGate parser requires a FortiGate device.")

    lines = config_text.splitlines()
    parsed: list[PolicyRule] = []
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
        tokens = _line_tokens(line, number)
        if not tokens:
            continue

        if tokens[:3] == ["config", "firewall", "policy"]:
            policies, end_index = _parse_policy_section(
                lines, index, device, current_vdom, len(parsed)
            )
            parsed.extend(policies)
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

    return parsed


def parse_firewall_policies_from_lines(
    lines: Iterable[str], device: Device
) -> list[PolicyRule]:
    return parse_firewall_policies("\n".join(lines), device)
