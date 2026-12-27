"""Offline parser for FortiGate CLI configuration exports."""
from __future__ import annotations

import shlex
from collections.abc import Iterable

from t_forticheck.models import Device, PolicyRule, Vendor


class FortiGateParseError(ValueError):
    """Malformed or unsupported FortiGate configuration input."""


def _tokens(line: str) -> list[str]:
    try:
        return shlex.split(line, comments=False, posix=True)
    except ValueError as exc:
        raise FortiGateParseError(
            f"Invalid quoting in configuration line: {line!r}"
        ) from exc


def parse_firewall_policies(config_text: str, device: Device) -> list[PolicyRule]:
    """Parse config firewall policy blocks from a FortiOS text backup."""
    if device.vendor != Vendor.FORTIGATE:
        raise FortiGateParseError("FortiGate parser requires a FortiGate device.")
    in_policy = False
    current_id: str | None = None
    current: dict[str, list[str]] = {}
    parsed: list[PolicyRule] = []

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
            name=(values("name") or [None])[0],
            source_zones=values("srcintf"),
            destination_zones=values("dstintf"),
            sources=values("srcaddr"),
            destinations=values("dstaddr"),
            services=values("service"),
            action=action,
            enabled=status != "disable",
            logging=(values("logtraffic") or [""])[0].lower() not in {"", "disable"},
            nat=(values("nat") or ["disable"])[0].lower() == "enable",
            position=len(parsed) + 1,
            raw_ref=f"config firewall policy/edit {current_id}",
        ))
        current_id = None
        current = {}

    for raw_line in config_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        tokens = _tokens(line)
        if not tokens:
            continue
        if tokens[:3] == ["config", "firewall", "policy"]:
            in_policy = True
            continue
        if not in_policy:
            continue
        if tokens[0] == "edit":
            if current_id is not None:
                finish()
            if len(tokens) != 2:
                raise FortiGateParseError(f"Invalid policy edit statement: {line}")
            current_id = tokens[1]
            current = {}
        elif tokens[0] == "set" and current_id is not None:
            if len(tokens) < 3:
                raise FortiGateParseError(f"Invalid set statement: {line}")
            current[tokens[1]] = tokens[2:]
        elif tokens[0] == "unset" and current_id is not None and len(tokens) == 2:
            current.pop(tokens[1], None)
        elif tokens[0] == "next" and current_id is not None:
            finish()
        elif tokens[0] == "end":
            finish()
            in_policy = False
    if current_id is not None:
        finish()
    return parsed


def parse_firewall_policies_from_lines(
    lines: Iterable[str], device: Device
) -> list[PolicyRule]:
    return parse_firewall_policies("\n".join(lines), device)
