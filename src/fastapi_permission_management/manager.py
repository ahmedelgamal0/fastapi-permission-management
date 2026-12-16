"""The permission manager: writes grants and invalidates the cache."""

from __future__ import annotations

from dataclasses import dataclass, field

from fastapi_permission_management.cache import PermissionCache
from fastapi_permission_management.checker import _side_matches
from fastapi_permission_management.definition_manager import PermissionDefinitionManager
from fastapi_permission_management.events import EventBuffer, PermissionGranted, PermissionRevoked
from fastapi_permission_management.exceptions import PermissionSideMismatchError
from fastapi_permission_management.stores.base import PermissionGrant, PermissionGrantStore


@dataclass(frozen=True)
class GrantedProvider:
    provider_name: str
    provider_key: str


@dataclass(frozen=True)
class PermissionGrantInfo:
    """One defined permission as seen from a single provider key."""

    name: str
    display_name: str | None
    parent_name: str | None
    is_granted: bool
    granted_providers: list[GrantedProvider] = field(default_factory=list)


class PermissionManager:
    """Reads and writes the grants of one provider key in one tenant (ABP ``IPermissionManager``).

    ``tenant_id=None`` is the host. Every write invalidates the cache entries of exactly the
    affected ``(provider_name, provider_key, tenant_id)``.

    With an ``events`` buffer, every real change records a ``PermissionGranted`` /
    ``PermissionRevoked``; a no-op (already granted, nothing to revoke) records nothing. The
    caller flushes the buffer after committing.
    """

    def __init__(
        self,
        definitions: PermissionDefinitionManager,
        grant_store: PermissionGrantStore,
        cache: PermissionCache | None = None,
        events: EventBuffer | None = None,
    ) -> None:
        self._definitions = definitions
        self._grants = grant_store
        self._cache = cache
        self._events = events

    async def get_all(
        self, provider_name: str, provider_key: str, tenant_id: str | None = None
    ) -> list[PermissionGrantInfo]:
        """Every defined permission, with whether this provider key has it granted."""
        stored = await self._grants.get_grants(provider_name, provider_key, tenant_id)
        granted = {g.name for g in stored}
        provider = GrantedProvider(provider_name, provider_key)
        return [
            PermissionGrantInfo(
                name=d.name,
                display_name=d.display_name,
                parent_name=d.parent.name if d.parent else None,
                is_granted=d.name in granted,
                granted_providers=[provider] if d.name in granted else [],
            )
            for d in self._definitions.get_all()
        ]

    async def set(
        self,
        name: str,
        provider_name: str,
        provider_key: str,
        is_granted: bool,
        tenant_id: str | None = None,
    ) -> None:
        """Grant or revoke ``name``.

        Raises ``PermissionNotDefinedError`` for an unknown name and, when granting,
        ``PermissionSideMismatchError`` if the permission's side does not fit ``tenant_id``.
        Revoking never checks the side, so stale grants can always be removed.
        """
        definition = self._definitions.get(name)
        if is_granted and not _side_matches(definition, tenant_id):
            raise PermissionSideMismatchError(name, tenant_id)
        grant = PermissionGrant(name, provider_name, provider_key, tenant_id)
        try:
            changed = await (self._grants.add(grant) if is_granted else self._grants.delete(grant))
            if changed and self._events is not None:
                self._events.record(
                    PermissionGranted if is_granted else PermissionRevoked,
                    tenant_id=tenant_id,
                    name=name,
                    provider_name=provider_name,
                    provider_key=provider_key,
                )
        finally:
            if self._cache is not None:
                await self._cache.invalidate(provider_name, provider_key, tenant_id)

    async def grant(
        self, name: str, provider_name: str, provider_key: str, tenant_id: str | None = None
    ) -> None:
        await self.set(name, provider_name, provider_key, True, tenant_id)

    async def revoke(
        self, name: str, provider_name: str, provider_key: str, tenant_id: str | None = None
    ) -> None:
        await self.set(name, provider_name, provider_key, False, tenant_id)
