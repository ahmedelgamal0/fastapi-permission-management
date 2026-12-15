"""Tortoise implementations of the store protocols.

``session`` is an optional :class:`~fastapi_permission_management.stores.tortoise.TortoiseSession`.
With one, every query joins its transaction; with ``None`` queries use the global connection
and are applied immediately.
"""

from __future__ import annotations

from collections.abc import Collection
from contextlib import AbstractAsyncContextManager, nullcontext
from typing import Any, cast

from tortoise.exceptions import IntegrityError

from fastapi_permission_management.stores.base import PermissionGrant, Role
from fastapi_permission_management.stores.tortoise.models import (
    PermissionGrantModel,
    RoleModel,
    UserRoleModel,
    tenant_key,
)


class _Base:
    def __init__(self, session: Any = None) -> None:
        self._session = session

    @property
    def _db(self) -> Any:
        """The transaction's connection (it changes after commit), or ``None``."""
        return self._session.connection if self._session is not None else None

    def _savepoint(self) -> AbstractAsyncContextManager[Any]:
        """A SAVEPOINT in the session's transaction; nothing to wrap when there is none.

        Tortoise has no public savepoint API, so this uses the private
        ``BaseDBAsyncClient._in_transaction`` (nested use creates a SAVEPOINT). It is verified
        on tortoise-orm 1.x; ``pyproject.toml`` caps the range at ``<2`` and
        ``tests/test_tortoise_private_api.py`` fails loudly if the attribute disappears.
        """
        db = self._db
        if db is None:
            return nullcontext()
        return cast("AbstractAsyncContextManager[Any]", db._in_transaction())


class TortoisePermissionGrantStore(_Base):
    def _match(self, grant: PermissionGrant) -> Any:
        return PermissionGrantModel.filter(
            name=grant.name,
            provider_name=grant.provider_name,
            provider_key=grant.provider_key,
            tenant_key=tenant_key(grant.tenant_id),
        ).using_db(self._db)

    def _provider(self, provider_name: str, provider_key: str, tenant_id: str | None) -> Any:
        return PermissionGrantModel.filter(
            provider_name=provider_name,
            provider_key=provider_key,
            tenant_key=tenant_key(tenant_id),
        ).using_db(self._db)

    async def get_grants(
        self, provider_name: str, provider_key: str, tenant_id: str | None
    ) -> list[PermissionGrant]:
        query = self._provider(provider_name, provider_key, tenant_id)
        names = await query.order_by("name").values_list("name", flat=True)
        return [PermissionGrant(n, provider_name, provider_key, tenant_id) for n in names]

    async def is_granted(
        self, name: str, provider_name: str, provider_key: str, tenant_id: str | None
    ) -> bool:
        grant = PermissionGrant(name, provider_name, provider_key, tenant_id)
        return bool(await self._match(grant).exists())

    async def get_granted_names(
        self,
        names: Collection[str],
        provider_name: str,
        provider_key: str,
        tenant_id: str | None,
    ) -> set[str]:
        if not names:
            return set()
        query = self._provider(provider_name, provider_key, tenant_id)
        found = await query.filter(name__in=list(names)).values_list("name", flat=True)
        return set(found)

    async def _exists(self, grant: PermissionGrant) -> bool:
        return bool(await self._match(grant).exists())

    async def add(self, grant: PermissionGrant) -> bool:
        if await self._exists(grant):
            return False
        try:
            # SAVEPOINT: on PostgreSQL a failed statement aborts the whole open transaction, so
            # a concurrent insert must only undo this insert (a no-op wrapper without a session).
            async with self._savepoint():
                await PermissionGrantModel.create(
                    name=grant.name,
                    provider_name=grant.provider_name,
                    provider_key=grant.provider_key,
                    tenant_id=grant.tenant_id,
                    tenant_key=tenant_key(grant.tenant_id),
                    using_db=self._db,
                )
        except IntegrityError:  # a concurrent insert won
            return False
        return True

    async def delete(self, grant: PermissionGrant) -> bool:
        return int(await self._match(grant).delete()) > 0

    async def delete_all_for_provider(
        self, provider_name: str, provider_key: str, tenant_id: str | None
    ) -> int:
        return int(await self._provider(provider_name, provider_key, tenant_id).delete())


def _to_role(row: RoleModel) -> Role:
    return Role(
        name=row.name,
        tenant_id=row.tenant_id,
        is_static=row.is_static,
        is_default=row.is_default,
        is_public=row.is_public,
        id=row.id,
    )


def _copy_role(role: Role) -> Role:
    return Role(
        name=role.name,
        tenant_id=role.tenant_id,
        is_static=role.is_static,
        is_default=role.is_default,
        is_public=role.is_public,
        id=role.id,
    )


class TortoiseRoleStore(_Base):
    def _roles(self, **filters: Any) -> Any:
        return RoleModel.filter(**filters).using_db(self._db)

    async def _name_taken(self, name: str, tenant_id: str | None, exclude_id: str | None) -> bool:
        query = self._roles(name=name, tenant_key=tenant_key(tenant_id))
        if exclude_id is not None:
            query = query.exclude(id=exclude_id)
        return bool(await query.exists())

    async def get(self, role_id: str) -> Role | None:
        row = await self._roles(id=role_id).first()
        return _to_role(row) if row else None

    async def get_by_name(self, name: str, tenant_id: str | None) -> Role | None:
        row = await self._roles(name=name, tenant_key=tenant_key(tenant_id)).first()
        return _to_role(row) if row else None

    async def get_existing_names(self, names: Collection[str], tenant_id: str | None) -> set[str]:
        if not names:
            return set()
        query = self._roles(name__in=list(names), tenant_key=tenant_key(tenant_id))
        return set(await query.values_list("name", flat=True))

    async def list_default(self, tenant_id: str | None) -> list[Role]:
        query = self._roles(is_default=True, tenant_key=tenant_key(tenant_id))
        return [_to_role(r) for r in await query.order_by("name")]

    async def list(self, tenant_id: str | None) -> list[Role]:
        query = self._roles(tenant_key=tenant_key(tenant_id))
        return [_to_role(r) for r in await query.order_by("name")]

    async def add(self, role: Role) -> Role:
        if await self._roles(id=role.id).exists() or await self._name_taken(
            role.name, role.tenant_id, None
        ):
            raise ValueError(f"Role {role.name!r} already exists.")
        try:
            async with self._savepoint():
                await RoleModel.create(
                    id=role.id,
                    name=role.name,
                    tenant_id=role.tenant_id,
                    tenant_key=tenant_key(role.tenant_id),
                    is_static=role.is_static,
                    is_default=role.is_default,
                    is_public=role.is_public,
                    using_db=self._db,
                )
        except IntegrityError as exc:
            raise ValueError(f"Role {role.name!r} already exists.") from exc
        return _copy_role(role)

    async def update(self, role: Role) -> Role:
        row = await self._roles(id=role.id).first()
        if row is None:
            raise KeyError(role.id)
        if await self._name_taken(role.name, role.tenant_id, role.id):
            raise ValueError(f"Role {role.name!r} already exists.")
        row.name = role.name
        row.tenant_id = role.tenant_id
        row.tenant_key = tenant_key(role.tenant_id)
        row.is_static = role.is_static
        row.is_default = role.is_default
        row.is_public = role.is_public
        try:
            async with self._savepoint():
                await row.save(using_db=self._db)
        except IntegrityError as exc:
            raise ValueError(f"Role {role.name!r} already exists.") from exc
        return _copy_role(role)

    async def delete(self, role_id: str) -> bool:
        return int(await self._roles(id=role_id).delete()) > 0


class TortoiseUserRoleStore(_Base):
    def _rows(self, **filters: Any) -> Any:
        return UserRoleModel.filter(**filters).using_db(self._db)

    async def get_roles(self, user_id: str, tenant_id: str | None) -> list[str]:
        query = self._rows(user_id=user_id, tenant_key=tenant_key(tenant_id))
        return list(await query.order_by("id").values_list("role_name", flat=True))

    async def set_roles(self, user_id: str, tenant_id: str | None, roles: Collection[str]) -> None:
        await self.delete_all_for_user(user_id, tenant_id)
        rows = [
            UserRoleModel(
                user_id=user_id,
                tenant_id=tenant_id,
                tenant_key=tenant_key(tenant_id),
                role_name=r,
            )
            for r in dict.fromkeys(roles)
        ]
        if rows:
            await UserRoleModel.bulk_create(rows, using_db=self._db)

    async def delete_all_for_user(self, user_id: str, tenant_id: str | None) -> None:
        await self._rows(user_id=user_id, tenant_key=tenant_key(tenant_id)).delete()

    async def remove_role_from_all_users(self, role_name: str, tenant_id: str | None) -> None:
        await self._rows(role_name=role_name, tenant_key=tenant_key(tenant_id)).delete()

    async def rename_role(self, old_name: str, new_name: str, tenant_id: str | None) -> None:
        key = tenant_key(tenant_id)
        # Drop old rows of users who already hold the new name (avoids a unique violation).
        holders = await self._rows(role_name=new_name, tenant_key=key).values_list(
            "user_id", flat=True
        )
        if holders:
            await self._rows(role_name=old_name, tenant_key=key, user_id__in=list(holders)).delete()
        await self._rows(role_name=old_name, tenant_key=key).update(role_name=new_name)
