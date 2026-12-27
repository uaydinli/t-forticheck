"""Provider contract. All collectors are read-only in the foundation release."""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any
from t_forticheck.models import Device, PolicyRule


class ProviderError(RuntimeError):
    """Safe, user-facing provider failure."""


class FirewallProvider(ABC):
    vendor: str

    @abstractmethod
    async def healthcheck(self, device: Device) -> bool:
        """Verify connectivity without changing device state."""

    @abstractmethod
    async def collect_config(self, device: Device) -> dict[str, Any]:
        """Collect configuration using read-only permissions."""

    @abstractmethod
    def parse_policies(self, device: Device, config: dict[str, Any]) -> list[PolicyRule]:
        """Translate vendor configuration into canonical rules."""

    async def apply_change(self, *_: Any, **__: Any) -> None:
        raise NotImplementedError("Write operations are disabled in foundation release.")
