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

    _GROUP_TYPES = {
        "address": "address_group",
        "address6": "address6_group",
        "service": "service_group",
    }
    _MEMBER_TYPES = {
        "address_group": "address",
        "address6_group": "address6",
        "service_group": "service",
    }

    def __init__(self, objects: list[FirewallObject]) -> None:
        self._objects = {
            (item.vdom, item.object_type, item.name): item for item in objects
        }

    def resolve(
        self, name: str, vdom: str = "root", object_type: str = "address"
    ) -> ObjectResolution:
        result = ObjectResolution()
        item = self._lookup(vdom, object_type, name)
        if item is None:
            result.unresolved.append(name)
            return result
        self._walk(item, [], result)
        return result

    def _lookup(self, vdom: str, object_type: str, name: str) -> FirewallObject | None:
        item = self._objects.get((vdom, object_type, name))
        if item is None:
            group_type = self._GROUP_TYPES.get(object_type)
            if group_type is not None:
                item = self._objects.get((vdom, group_type, name))
        return item

    def _walk(
        self,
        item: FirewallObject,
        path: list[str],
        result: ObjectResolution,
    ) -> None:
        if item.name in path:
            result.cycles.append(path[path.index(item.name):] + [item.name])
            return
        child_type = self._MEMBER_TYPES.get(item.object_type)
        if child_type is None:
            result.resolved.append(item)
            return
        for member in item.members:
            child = self._lookup(item.vdom, child_type, member)
            if child is None:
                result.unresolved.append(member)
            else:
                self._walk(child, path + [item.name], result)
