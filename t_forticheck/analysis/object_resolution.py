"""Conservative FortiGate object-group resolution."""
from __future__ import annotations

from dataclasses import dataclass, field

from t_forticheck.models import FirewallObject


@dataclass
class ObjectResolution:
    resolved: list[FirewallObject] = field(default_factory=list)
    unresolved: list[str] = field(default_factory=list)
    cycles: list[list[str]] = field(default_factory=list)


class ObjectResolver:
    """Resolve static address/service groups without guessing dynamic semantics."""

    def __init__(self, objects: list[FirewallObject]) -> None:
        self._objects = {
            (item.vdom, item.object_type, item.name): item for item in objects
        }
        self._groups = {
            "address_group": "address",
            "address6_group": "address6",
            "service_group": "service",
        }

    def resolve(
        self, name: str, vdom: str = "root", object_type: str = "address"
    ) -> ObjectResolution:
        result = ObjectResolution()
        self._walk(name, vdom, object_type, [], result)
        return result

    def _walk(
        self,
        name: str,
        vdom: str,
        object_type: str,
        path: list[str],
        result: ObjectResolution,
    ) -> None:
        key = (vdom, object_type, name)
        item = self._objects.get(key)
        if item is None:
            result.unresolved.append(name)
            return
        if name in path:
            result.cycles.append(path[path.index(name):] + [name])
            return
        if item.object_type not in self._groups:
            result.resolved.append(item)
            return
        child_type = self._groups[item.object_type]
        for member in item.members:
            self._walk(member, vdom, child_type, path + [name], result)
