"""Data seeding: static roles, and every permission granted to the admin role."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field

from fastapi_permission_management.cache import PermissionCache
from fastapi_permission_management.checker import _side_matches
from fastapi_permission_management.definition_manager import PermissionDefinitionManager
from fastapi_permission_management.events import EventBuffer, RoleCreated
from fastapi_permission_management.manager import PermissionManager
from fastapi_permission_management.stores.base import PermissionGrantStore, Role, RoleStore
from fastapi_permission_management.value_providers import ROLE_PROVIDER


@dataclass(frozen=True)
class SeedResult:
    """What a :meth:`PermissionDataSeeder.seed` run changed; empty when nothing was needed."""

    roles_created: list[str] = field(default_factory=list)
    permissions_granted: list[str] = field(default_factory=list)

    @property
    def changed(self) -> bool:
        return bool(self.roles_created or self.permissions_granted)


class PermissionDataSeeder:
    """Creates the static roles and grants every permission to the admin role (ABP data seed).

    Only permissions whose multi-tenancy side matches the seeded context are granted: host
    seeding (``tenant_id=None``) skips tenant-only permissions and tenant seeding skips
    host-only ones. Seeding is idempotent, so run it on every startup or after adding
    permissions. Existing admin grant rows, including Prohibited ones, are never overridden.
    Like the stores it only flushes; the caller commits. With an ``events`` buffer it records
    ``RoleCreated`` / ``PermissionGranted``; flush the buffer after the commit.
    """

    def __init__(
        self,
        definitions: PermissionDefinitionManager,
        role_store: RoleStore,
        grant_store: PermissionGrantStore,
        cache: PermissionCache | None = None,
        *,
        admin_role: str = "admin",
        static_roles: Sequence[str] = (),
        events: EventBuffer | None = None,
    ) -> None:
        self._definitions = definitions
        self._roles = role_store
        self._grants = grant_store
        self._manager = PermissionManager(definitions, grant_store, cache, events)
        self._events = events
        self._admin_role = admin_role
        self._static_roles = list(dict.fromkeys([admin_role, *static_roles]))

    async def seed(self, tenant_id: str | None = None) -> SeedResult:
        """Seed one context (``None`` is the host); call once per tenant to seed tenants."""
        created: list[str] = []
        for name in self._static_roles:
            if await self._roles.get_by_name(name, tenant_id) is None:
                role = await self._roles.add(Role(name=name, tenant_id=tenant_id, is_static=True))
                if self._events is not None:
                    self._events.record(
                        RoleCreated,
                        tenant_id=tenant_id,
                        role_id=role.id,
                        name=role.name,
                        is_static=True,
                    )
                created.append(name)

        existing = {
            g.name
            for g in await self._grants.get_grants(ROLE_PROVIDER, self._admin_role, tenant_id)
        }
        granted: list[str] = []
        for definition in self._definitions.get_all():
            if definition.name in existing or not _side_matches(definition, tenant_id):
                continue
            await self._manager.grant(definition.name, ROLE_PROVIDER, self._admin_role, tenant_id)
            granted.append(definition.name)
        return SeedResult(roles_created=created, permissions_granted=granted)
