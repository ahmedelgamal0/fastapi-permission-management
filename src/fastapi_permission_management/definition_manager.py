"""Registry of all permission definitions."""

from __future__ import annotations

from collections.abc import Iterable

from fastapi_permission_management.definitions import (
    PermissionDefinition,
    PermissionDefinitionContext,
    PermissionDefinitionProvider,
    PermissionGroup,
)
from fastapi_permission_management.exceptions import (
    DuplicatePermissionError,
    PermissionNotDefinedError,
)


class PermissionDefinitionManager:
    """Runs providers once, flattens the tree and rejects duplicate names.

    Definitions are treated as frozen once the manager is built: the registry
    is not updated if a definition is later mutated (e.g. ``add_child()`` or
    changing ``is_enabled``). A child added afterwards is simply undefined.
    """

    def __init__(self, providers: Iterable[PermissionDefinitionProvider]) -> None:
        ctx = PermissionDefinitionContext()
        for provider in providers:
            provider.define(ctx)
        self._groups = ctx.groups
        self._by_name: dict[str, PermissionDefinition] = {}
        for group in self._groups:
            for permission in group.permissions:
                self._register(permission)

    def _register(self, permission: PermissionDefinition) -> None:
        if permission.name in self._by_name:
            raise DuplicatePermissionError(permission.name)
        self._by_name[permission.name] = permission
        for child in permission.children:
            self._register(child)

    def get(self, name: str) -> PermissionDefinition:
        """Return the definition or raise ``PermissionNotDefinedError``."""
        try:
            return self._by_name[name]
        except KeyError:
            raise PermissionNotDefinedError(name) from None

    def get_or_none(self, name: str) -> PermissionDefinition | None:
        return self._by_name.get(name)

    def get_all(self) -> list[PermissionDefinition]:
        """All permissions, flattened (parents before their children)."""
        return list(self._by_name.values())

    def get_groups(self) -> list[PermissionGroup]:
        return list(self._groups)
