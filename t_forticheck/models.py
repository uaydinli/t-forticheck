"""Vendor-neutral canonical policy and object models."""
from enum import StrEnum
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


class PolicyRule(BaseModel):
    model_config = ConfigDict(extra="forbid")
    vendor: Vendor
    device_id: str
    tenant_id: str
    policy_id: str
    name: str | None = None
    vdom: str = "root"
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


class FirewallObject(BaseModel):
    """Parsed FortiGate address/service object; values remain vendor-native."""
    model_config = ConfigDict(extra="forbid")
    vendor: Vendor = Vendor.FORTIGATE
    device_id: str
    tenant_id: str
    vdom: str = "root"
    object_type: str
    name: str
    attributes: dict[str, list[str]] = Field(default_factory=dict)
    members: list[str] = Field(default_factory=list)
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
