"""Provider registration and lookup."""
from t_forticheck.providers.base import FirewallProvider


class ProviderRegistry:
    def __init__(self) -> None:
        self._providers: dict[str, FirewallProvider] = {}

    def register(self, provider: FirewallProvider) -> None:
        if provider.vendor in self._providers:
            raise ValueError(f"Provider already registered: {provider.vendor}")
        self._providers[provider.vendor] = provider

    def get(self, vendor: str) -> FirewallProvider:
        try:
            return self._providers[vendor]
        except KeyError as exc:
            raise LookupError(f"Unsupported vendor: {vendor}") from exc

    def vendors(self) -> tuple[str, ...]:
        return tuple(sorted(self._providers))
