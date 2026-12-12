"""Permission definitions: groups, a parent/child tree and the provider ABC."""

from __future__ import annotations

import enum
from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from fastapi_permission_management.exceptions import DuplicatePermissionError


class MultiTenancySide(enum.Enum):
    """Which context a permission applies to."""

    HOST = "host"
    TENANT = "tenant"
    BOTH = "both"


@dataclass(eq=False)
class PermissionDefinition:
    """A single permission. ``side`` and ``is_enabled`` are per definition, never inherited."""

    name: str
    display_name: str | None = None
    parent: PermissionDefinition | None = field(default=None, repr=False)
    children: list[PermissionDefinition] = field(default_factory=list, repr=False)
    multi_tenancy_side: MultiTenancySide = MultiTenancySide.BOTH
    is_enabled: bool = True

    def add_child(
        self,
        name: str,
        display_name: str | None = None,
        *,
        multi_tenancy_side: MultiTenancySide = MultiTenancySide.BOTH,
        is_enabled: bool = True,
    ) -> PermissionDefinition:
        """Create a child permission whose ``parent`` is this definition."""
        child = PermissionDefinition(
            name=name,
            display_name=display_name,
            parent=self,
            multi_tenancy_side=multi_tenancy_side,
            is_enabled=is_enabled,
        )
        self.children.append(child)
        return child


@dataclass(eq=False)
class PermissionGroup:
    """A named group of top-level permissions."""

    name: str
    display_name: str | None = None
    permissions: list[PermissionDefinition] = field(default_factory=list, repr=False)

    def add_permission(
        self,
        name: str,
        display_name: str | None = None,
        *,
        multi_tenancy_side: MultiTenancySide = MultiTenancySide.BOTH,
        is_enabled: bool = True,
    ) -> PermissionDefinition:
        """Create a top-level permission in this group."""
        permission = PermissionDefinition(
            name=name,
            display_name=display_name,
            multi_tenancy_side=multi_tenancy_side,
            is_enabled=is_enabled,
        )
        self.permissions.append(permission)
        return permission


class PermissionDefinitionContext:
    """Collects groups while providers run. Shared across providers."""

    def __init__(self) -> None:
        self._groups: dict[str, PermissionGroup] = {}

    @property
    def groups(self) -> list[PermissionGroup]:
        return list(self._groups.values())

    def add_group(self, name: str, display_name: str | None = None) -> PermissionGroup:
        """Add a new group. Raises ``DuplicatePermissionError`` if the name exists."""
        if name in self._groups:
            raise DuplicatePermissionError(name, kind="Permission group")
        group = PermissionGroup(name=name, display_name=display_name)
        self._groups[name] = group
        return group

    def get_group(self, name: str) -> PermissionGroup:
        """Return an existing group (so a provider can extend another's). Raises ``KeyError``."""
        try:
            return self._groups[name]
        except KeyError:
            raise KeyError(f"Permission group {name!r} is not defined.") from None


class PermissionDefinitionProvider(ABC):
    """Subclass and implement :meth:`define` to declare permissions in code."""

    @abstractmethod
    def define(self, ctx: PermissionDefinitionContext) -> None: ...
