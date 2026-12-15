"""Store protocols and the plain data types they exchange.

``tenant_id=None`` always means the host. Host and tenant data are isolated.
"""

from __future__ import annotations

import uuid
from collections.abc import Collection
from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable


@dataclass(frozen=True)
class PermissionGrant:
    """A permission granted to a provider (role, user or client)."""

    name: str
    provider_name: str
    provider_key: str
    tenant_id: str | None = None


@dataclass
class Role:
    """A role. Static roles cannot be renamed or deleted by the management API."""

    name: str
    tenant_id: str | None = None
    is_static: bool = False
    is_default: bool = False
    is_public: bool = False
    id: str = field(default_factory=lambda: str(uuid.uuid4()))


@runtime_checkable
class PermissionGrantStore(Protocol):
    async def get_grants(
        self, provider_name: str, provider_key: str, tenant_id: str | None
    ) -> list[PermissionGrant]:
        """Return all grants of one provider in one tenant."""
        ...

    async def is_granted(
        self, name: str, provider_name: str, provider_key: str, tenant_id: str | None
    ) -> bool: ...

    async def get_granted_names(
        self,
        names: Collection[str],
        provider_name: str,
        provider_key: str,
        tenant_id: str | None,
    ) -> set[str]:
        """Bulk lookup: the subset of ``names`` granted to the provider."""
        ...

    async def add(self, grant: PermissionGrant) -> bool:
        """Add a grant. Idempotent; returns True if it was newly added."""
        ...

    async def delete(self, grant: PermissionGrant) -> bool:
        """Delete a grant; returns True if it existed."""
        ...

    async def delete_all_for_provider(
        self, provider_name: str, provider_key: str, tenant_id: str | None
    ) -> int:
        """Delete every grant of one provider key in one tenant; returns how many."""
        ...


@runtime_checkable
class RoleStore(Protocol):
    async def get(self, role_id: str) -> Role | None: ...

    async def get_by_name(self, name: str, tenant_id: str | None) -> Role | None: ...

    async def get_existing_names(self, names: Collection[str], tenant_id: str | None) -> set[str]:
        """Bulk lookup: the subset of ``names`` that are roles in this tenant."""
        ...

    async def list_default(self, tenant_id: str | None) -> list[Role]:
        """Roles flagged ``is_default`` in this tenant, ordered by name."""
        ...

    async def list(self, tenant_id: str | None) -> list[Role]: ...

    async def add(self, role: Role) -> Role:
        """Create a role. Raises ``ValueError`` on a duplicate name in the tenant."""
        ...

    async def update(self, role: Role) -> Role:
        """Update a role by id. Raises ``KeyError`` if missing, ``ValueError`` on name clash."""
        ...

    async def delete(self, role_id: str) -> bool:
        """Delete a role; returns True if it existed."""
        ...


@runtime_checkable
class UserRoleStore(Protocol):
    async def get_roles(self, user_id: str, tenant_id: str | None) -> list[str]:
        """Return the role names assigned to a user."""
        ...

    async def set_roles(self, user_id: str, tenant_id: str | None, roles: Collection[str]) -> None:
        """Replace the user's roles with ``roles``."""
        ...

    async def delete_all_for_user(self, user_id: str, tenant_id: str | None) -> None:
        """Remove every role assignment of one user in this tenant."""
        ...

    async def remove_role_from_all_users(self, role_name: str, tenant_id: str | None) -> None:
        """Remove every assignment of ``role_name`` in this tenant."""
        ...

    async def rename_role(self, old_name: str, new_name: str, tenant_id: str | None) -> None:
        """Move every assignment of ``old_name`` to ``new_name`` in this tenant."""
        ...
