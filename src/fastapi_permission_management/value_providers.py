"""Value providers: each decides, for a principal, whether permissions are granted."""

from __future__ import annotations

import enum
from abc import ABC, abstractmethod
from collections.abc import Collection
from typing import ClassVar, Literal

from fastapi_permission_management.cache import PermissionCache
from fastapi_permission_management.principal import CurrentPrincipal
from fastapi_permission_management.stores.base import (
    PermissionGrantStore,
    RoleStore,
    UserRoleStore,
)

USER_PROVIDER = "U"
ROLE_PROVIDER = "R"
CLIENT_PROVIDER = "C"

RoleSource = Literal["principal", "store", "both"]


class PermissionGrantResult(enum.Enum):
    GRANTED = "granted"
    PROHIBITED = "prohibited"
    UNDEFINED = "undefined"


class PermissionValueProvider(ABC):
    """Base class. Subclasses name themselves and say which provider keys apply.

    The default :meth:`check_many` reads grants of each key from the grant store
    (one batched query per key, skipped on cache hits). Override it to implement
    other semantics, including ``PROHIBITED``.
    """

    name: ClassVar[str]

    def __init__(self, grant_store: PermissionGrantStore) -> None:
        self._grants = grant_store

    @abstractmethod
    async def get_provider_keys(self, principal: CurrentPrincipal) -> list[str]:
        """Provider keys of the principal (user id, role names, client id)."""

    async def check_many(
        self,
        principal: CurrentPrincipal,
        names: Collection[str],
        cache: PermissionCache | None = None,
    ) -> dict[str, PermissionGrantResult]:
        wanted = list(dict.fromkeys(names))
        granted: set[str] = set()
        if wanted:
            for key in await self.get_provider_keys(principal):
                granted |= await self._granted_for_key(key, wanted, principal.tenant_id, cache)
        return {
            n: PermissionGrantResult.GRANTED if n in granted else PermissionGrantResult.UNDEFINED
            for n in wanted
        }

    async def _granted_for_key(
        self,
        key: str,
        names: list[str],
        tenant_id: str | None,
        cache: PermissionCache | None,
    ) -> set[str]:
        cached: dict[str, bool] = {}
        if cache is not None:
            cached = await cache.get_many(self.name, key, tenant_id, names)
        granted = {n for n, ok in cached.items() if ok}
        missing = [n for n in names if n not in cached]
        if missing:
            found = await self._grants.get_granted_names(missing, self.name, key, tenant_id)
            granted |= found
            if cache is not None:
                await cache.set_many(self.name, key, tenant_id, {n: n in found for n in missing})
        return granted


class UserPermissionValueProvider(PermissionValueProvider):
    name = USER_PROVIDER

    async def get_provider_keys(self, principal: CurrentPrincipal) -> list[str]:
        return [principal.user_id] if principal.user_id else []


class ClientPermissionValueProvider(PermissionValueProvider):
    name = CLIENT_PROVIDER

    async def get_provider_keys(self, principal: CurrentPrincipal) -> list[str]:
        return [principal.client_id] if principal.client_id else []


class RolePermissionValueProvider(PermissionValueProvider):
    """Role names come from the principal, the user-role store, or both.

    Roles taken from the user-role store only count if a role of that name exists in the
    principal's tenant (one batched lookup per check). An assignment left behind by a
    half-finished rename or delete therefore grants nothing. Roles claimed by the principal
    (e.g. JWT claims) are not checked: they often have no row in the role store.
    """

    name = ROLE_PROVIDER

    def __init__(
        self,
        grant_store: PermissionGrantStore,
        user_role_store: UserRoleStore | None = None,
        role_store: RoleStore | None = None,
        *,
        role_source: RoleSource = "principal",
    ) -> None:
        super().__init__(grant_store)
        if role_source not in ("principal", "store", "both"):
            raise ValueError(f"Invalid role_source {role_source!r}.")
        if role_source != "principal" and user_role_store is None:
            raise ValueError(f"role_source={role_source!r} requires a user_role_store.")
        if role_source != "principal" and role_store is None:
            raise ValueError(f"role_source={role_source!r} requires a role_store.")
        self._user_roles = user_role_store
        self._role_store = role_store
        self._role_source = role_source

    async def get_provider_keys(self, principal: CurrentPrincipal) -> list[str]:
        roles: list[str] = []
        if self._role_source in ("principal", "both"):
            roles.extend(principal.roles)
        if (
            self._role_source in ("store", "both")
            and principal.user_id
            and self._user_roles
            and self._role_store
        ):
            assigned = await self._user_roles.get_roles(principal.user_id, principal.tenant_id)
            if assigned:
                existing = await self._role_store.get_existing_names(assigned, principal.tenant_id)
                roles.extend(r for r in assigned if r in existing)
        return list(dict.fromkeys(roles))
