"""In-memory store implementations for tests and prototypes."""

from __future__ import annotations

import copy
from collections.abc import Collection
from typing import Any

from fastapi_permission_management.stores.base import PermissionGrant, Role


class InMemoryPermissionGrantStore:
    def __init__(self) -> None:
        self._grants: set[PermissionGrant] = set()

    def snapshot(self) -> Any:
        """The current state, for ``InMemoryBackend`` rollbacks."""
        return self._grants

    def restore(self, state: Any) -> None:
        self._grants = state

    async def get_grants(
        self, provider_name: str, provider_key: str, tenant_id: str | None
    ) -> list[PermissionGrant]:
        return sorted(
            (
                g
                for g in self._grants
                if g.provider_name == provider_name
                and g.provider_key == provider_key
                and g.tenant_id == tenant_id
            ),
            key=lambda g: g.name,
        )

    async def is_granted(
        self, name: str, provider_name: str, provider_key: str, tenant_id: str | None
    ) -> bool:
        return PermissionGrant(name, provider_name, provider_key, tenant_id) in self._grants

    async def get_granted_names(
        self,
        names: Collection[str],
        provider_name: str,
        provider_key: str,
        tenant_id: str | None,
    ) -> set[str]:
        return {
            n
            for n in names
            if PermissionGrant(n, provider_name, provider_key, tenant_id) in self._grants
        }

    async def add(self, grant: PermissionGrant) -> bool:
        if grant in self._grants:
            return False
        self._grants.add(grant)
        return True

    async def delete(self, grant: PermissionGrant) -> bool:
        if grant not in self._grants:
            return False
        self._grants.remove(grant)
        return True

    async def delete_all_for_provider(
        self, provider_name: str, provider_key: str, tenant_id: str | None
    ) -> int:
        doomed = [
            g
            for g in self._grants
            if g.provider_name == provider_name
            and g.provider_key == provider_key
            and g.tenant_id == tenant_id
        ]
        self._grants.difference_update(doomed)
        return len(doomed)


class InMemoryRoleStore:
    def __init__(self) -> None:
        self._roles: dict[str, Role] = {}

    def snapshot(self) -> Any:
        """The current state, for ``InMemoryBackend`` rollbacks."""
        return self._roles

    def restore(self, state: Any) -> None:
        self._roles = state

    def _name_taken(self, name: str, tenant_id: str | None, exclude_id: str | None) -> bool:
        return any(
            r.name == name and r.tenant_id == tenant_id and r.id != exclude_id
            for r in self._roles.values()
        )

    async def get(self, role_id: str) -> Role | None:
        role = self._roles.get(role_id)
        return copy.copy(role) if role else None

    async def get_by_name(self, name: str, tenant_id: str | None) -> Role | None:
        for role in self._roles.values():
            if role.name == name and role.tenant_id == tenant_id:
                return copy.copy(role)
        return None

    async def get_existing_names(self, names: Collection[str], tenant_id: str | None) -> set[str]:
        wanted = set(names)
        return {r.name for r in self._roles.values() if r.tenant_id == tenant_id} & wanted

    async def list_default(self, tenant_id: str | None) -> list[Role]:
        return [r for r in await self.list(tenant_id) if r.is_default]

    async def list(self, tenant_id: str | None) -> list[Role]:
        return sorted(
            (copy.copy(r) for r in self._roles.values() if r.tenant_id == tenant_id),
            key=lambda r: r.name,
        )

    async def add(self, role: Role) -> Role:
        if role.id in self._roles or self._name_taken(role.name, role.tenant_id, None):
            raise ValueError(f"Role {role.name!r} already exists.")
        self._roles[role.id] = copy.copy(role)
        return copy.copy(role)

    async def update(self, role: Role) -> Role:
        if role.id not in self._roles:
            raise KeyError(role.id)
        if self._name_taken(role.name, role.tenant_id, role.id):
            raise ValueError(f"Role {role.name!r} already exists.")
        self._roles[role.id] = copy.copy(role)
        return copy.copy(role)

    async def delete(self, role_id: str) -> bool:
        return self._roles.pop(role_id, None) is not None


class InMemoryUserRoleStore:
    def __init__(self) -> None:
        self._roles: dict[tuple[str, str | None], list[str]] = {}

    def snapshot(self) -> Any:
        """The current state, for ``InMemoryBackend`` rollbacks."""
        return self._roles

    def restore(self, state: Any) -> None:
        self._roles = state

    async def get_roles(self, user_id: str, tenant_id: str | None) -> list[str]:
        return list(self._roles.get((user_id, tenant_id), []))

    async def set_roles(self, user_id: str, tenant_id: str | None, roles: Collection[str]) -> None:
        unique = list(dict.fromkeys(roles))
        if unique:
            self._roles[(user_id, tenant_id)] = unique
        else:
            self._roles.pop((user_id, tenant_id), None)

    async def delete_all_for_user(self, user_id: str, tenant_id: str | None) -> None:
        self._roles.pop((user_id, tenant_id), None)

    async def remove_role_from_all_users(self, role_name: str, tenant_id: str | None) -> None:
        for key in [k for k in self._roles if k[1] == tenant_id]:
            remaining = [r for r in self._roles[key] if r != role_name]
            if remaining:
                self._roles[key] = remaining
            else:
                del self._roles[key]

    async def rename_role(self, old_name: str, new_name: str, tenant_id: str | None) -> None:
        for key in [k for k in self._roles if k[1] == tenant_id]:
            renamed = [new_name if r == old_name else r for r in self._roles[key]]
            self._roles[key] = list(dict.fromkeys(renamed))
