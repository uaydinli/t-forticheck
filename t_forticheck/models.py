"""Vendor-neutral canonical models. Keep raw vendor payloads out of API responses."""
from __future__ import annotations

from enum import StrEnum
from ipaddress import IPv4Network, IPv6Network
from typing import Any
from pydantic import BaseModel, ConfigDict, Field


class Vendor(StrEnum):
    FORTIGATE = "fortigate"
    JUNIPER_SRX = "juniper_srx"
    CISCO = "cisco"
    OPNSENSE = "opnsense"
    PFSENSE = "pfsense"
    UNKNOWN = "unknown"


class Device(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    tenant_id: str
    name: str
    vendor: Vendor
    management_address: str
    enabled: bool = True


class AddressObject(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str
    networks: list[str] = Field(default_factory=list)
    dynamic: bool = False


class ServiceObject(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str
    protocol: str
    ports: list[str] = Field(default_factory=list)


class PolicyRule(BaseModel):
    """Normalized rule representation; semantics are adapter-owned and must be explicit."""
    model_config = ConfigDict(extra="forbid")
    vendor: Vendor
    device_id: str
    tenant_id: str
    policy_id: str
    name: str | None = None
    source_zones: list[str] = Field(default_factory=list)
    destination_zones: list[str] = Field(default_factory=list)
    sources: list[str] = Field(default_factory=list)
    destinations: list[str] = Field(default_factory=list)
    services: list[str] = Field(default_factory=list)
    action: str
    enabled: bool = True
    logging: bool = False
    nat: bool = False
    position: int | None = None
    raw_ref: str | None = None


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")
    finding_id: str
    tenant_id: str
    device_id: str
    rule_id: str | None = None
    analyzer: str
    severity: str
    title: str
    description: str
    remediation: str | None = None
    evidence: dict[str, Any] = Field(default_factory=dict)


def validate_network(value: str) -> str:
    """Validate and return normalized IPv4/IPv6 network strings."""
    from ipaddress import ip_network

    return str(ip_network(value, strict=False))
