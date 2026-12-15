"""Piccolo implementations of the store protocols.

Piccolo routes every query through the engine's *current transaction* (a context variable), so
the stores need no session: inside ``PiccoloSession`` / ``transaction_session`` their writes join
the transaction, outside it they are applied immediately. ``ctx`` is accepted for symmetry with
the other backends and ignored.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Collection
from contextlib import asynccontextmanager
from typing import Any

from fastapi_permission_management.stores.base import PermissionGrant, Role
from fastapi_permission_management.stores.piccolo.models import (
    PermissionGrantTable,
    RoleTable,
    UserRoleTable,
    grant_unique_key,
    role_unique_key,
    tenant_key,
    user_role_unique_key,
)


def is_integrity_error(exc: BaseException) -> bool:
    """Whether ``exc`` is a unique/integrity violation from sqlite3, asyncpg or psycopg."""
    return any(
        "IntegrityError" in c.__name__ or "UniqueViolation" in c.__name__ for c in type(exc).__mro__
    )


@asynccontextmanager
async def _savepoint() -> AsyncIterator[None]:
    """Run the block in a SAVEPOINT of the current transaction (a no-op outside one).

    On PostgreSQL a failed statement aborts the whole transaction; rolling back to the
    savepoint keeps it usable after an expected unique violation.
    """
    transaction = RoleTable._meta.db.current_transaction.get()
    if transaction is None:
        yield
        return
    savepoint = await transaction.savepoint()
    try:
        yield
    except BaseException:
        await savepoint.rollback_to()
        raise
    await savepoint.release()


class _Base:
    def __init__(self, session: Any = None) -> None:
        self._session = session


class PiccoloPermissionGrantStore(_Base):
    @staticmethod
    def _provider(provider_name: str, provider_key: str, tenant_id: str | None) -> Any:
        return [
            PermissionGrantTable.provider_name == provider_name,
            PermissionGrantTable.provider_key == provider_key,
            PermissionGrantTable.tenant_key == tenant_key(tenant_id),
        ]

    @staticmethod
    def _key(grant: PermissionGrant) -> str:
        return grant_unique_key(
            grant.name, grant.provider_name, grant.provider_key, grant.tenant_id
        )

    async def get_grants(
        self, provider_name: str, provider_key: str, tenant_id: str | None
    ) -> list[PermissionGrant]:
        rows = (
            await PermissionGrantTable.select(PermissionGrantTable.name)
            .where(*self._provider(provider_name, provider_key, tenant_id))
            .order_by(PermissionGrantTable.name)
            .run()
        )
        return [PermissionGrant(r["name"], provider_name, provider_key, tenant_id) for r in rows]

    async def is_granted(
        self, name: str, provider_name: str, provider_key: str, tenant_id: str | None
    ) -> bool:
        key = grant_unique_key(name, provider_name, provider_key, tenant_id)
        return bool(
            await PermissionGrantTable.exists().where(PermissionGrantTable.unique_key == key).run()
        )

    async def get_granted_names(
        self,
        names: Collection[str],
        provider_name: str,
        provider_key: str,
        tenant_id: str | None,
    ) -> set[str]:
        if not names:
            return set()
        rows = (
            await PermissionGrantTable.select(PermissionGrantTable.name)
            .where(*self._provider(provider_name, provider_key, tenant_id))
            .where(PermissionGrantTable.name.is_in(list(names)))
            .run()
        )
        return {r["name"] for r in rows}

    async def _exists(self, key: str) -> bool:
        return bool(
            await PermissionGrantTable.exists().where(PermissionGrantTable.unique_key == key).run()
        )

    async def add(self, grant: PermissionGrant) -> bool:
        key = self._key(grant)
        if await self._exists(key):
            return False
        row = PermissionGrantTable(
            name=grant.name,
            provider_name=grant.provider_name,
            provider_key=grant.provider_key,
            tenant_id=grant.tenant_id,
            tenant_key=tenant_key(grant.tenant_id),
            unique_key=key,
        )
        try:
            async with _savepoint():
                await PermissionGrantTable.insert(row).run()
        except Exception as exc:
            # A concurrent insert won.
            if is_integrity_error(exc):
                return False
            raise
        return True

    async def delete(self, grant: PermissionGrant) -> bool:
        deleted = (
            await PermissionGrantTable.delete()
            .where(PermissionGrantTable.unique_key == self._key(grant))
            .returning(PermissionGrantTable.id)
            .run()
        )
        return len(deleted) > 0

    async def delete_all_for_provider(
        self, provider_name: str, provider_key: str, tenant_id: str | None
    ) -> int:
        deleted = (
            await PermissionGrantTable.delete()
            .where(*self._provider(provider_name, provider_key, tenant_id))
            .returning(PermissionGrantTable.id)
            .run()
        )
        return len(deleted)


def _to_role(row: dict[str, Any]) -> Role:
    return Role(
        name=row["name"],
        tenant_id=row["tenant_id"],
        is_static=bool(row["is_static"]),
        is_default=bool(row["is_default"]),
        is_public=bool(row["is_public"]),
        id=row["id"],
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


class PiccoloRoleStore(_Base):
    @staticmethod
    async def _one(*conditions: Any) -> Role | None:
        row = await RoleTable.select().where(*conditions).first().run()
        return _to_role(row) if row else None

    async def get(self, role_id: str) -> Role | None:
        return await self._one(RoleTable.id == role_id)

    async def get_by_name(self, name: str, tenant_id: str | None) -> Role | None:
        return await self._one(RoleTable.unique_key == role_unique_key(name, tenant_id))

    async def get_existing_names(self, names: Collection[str], tenant_id: str | None) -> set[str]:
        if not names:
            return set()
        rows = (
            await RoleTable.select(RoleTable.name)
            .where(RoleTable.tenant_key == tenant_key(tenant_id))
            .where(RoleTable.name.is_in(list(names)))
            .run()
        )
        return {r["name"] for r in rows}

    async def list_default(self, tenant_id: str | None) -> list[Role]:
        rows = (
            await RoleTable.select()
            .where(RoleTable.is_default == True, RoleTable.tenant_key == tenant_key(tenant_id))  # noqa: E712
            .order_by(RoleTable.name)
            .run()
        )
        return [_to_role(r) for r in rows]

    async def list(self, tenant_id: str | None) -> list[Role]:
        rows = (
            await RoleTable.select()
            .where(RoleTable.tenant_key == tenant_key(tenant_id))
            .order_by(RoleTable.name)
            .run()
        )
        return [_to_role(r) for r in rows]

    async def add(self, role: Role) -> Role:
        key = role_unique_key(role.name, role.tenant_id)
        if (
            await RoleTable.exists()
            .where((RoleTable.id == role.id) | (RoleTable.unique_key == key))
            .run()
        ):
            raise ValueError(f"Role {role.name!r} already exists.")
        row = RoleTable(
            id=role.id,
            name=role.name,
            tenant_id=role.tenant_id,
            tenant_key=tenant_key(role.tenant_id),
            is_static=role.is_static,
            is_default=role.is_default,
            is_public=role.is_public,
            unique_key=key,
        )
        try:
            async with _savepoint():
                await RoleTable.insert(row).run()
        except Exception as exc:
            if is_integrity_error(exc):
                raise ValueError(f"Role {role.name!r} already exists.") from exc
            raise
        return _copy_role(role)

    async def _name_taken(self, unique_key: str, exclude_id: str) -> bool:
        return bool(
            await RoleTable.exists()
            .where(RoleTable.unique_key == unique_key, RoleTable.id != exclude_id)
            .run()
        )

    async def update(self, role: Role) -> Role:
        if not await RoleTable.exists().where(RoleTable.id == role.id).run():
            raise KeyError(role.id)
        key = role_unique_key(role.name, role.tenant_id)
        if await self._name_taken(key, role.id):
            raise ValueError(f"Role {role.name!r} already exists.")
        try:
            async with _savepoint():
                await (
                    RoleTable.update(
                        {
                            RoleTable.name: role.name,
                            RoleTable.tenant_id: role.tenant_id,
                            RoleTable.tenant_key: tenant_key(role.tenant_id),
                            RoleTable.is_static: role.is_static,
                            RoleTable.is_default: role.is_default,
                            RoleTable.is_public: role.is_public,
                            RoleTable.unique_key: key,
                        }
                    )
                    .where(RoleTable.id == role.id)
                    .run()
                )
        except Exception as exc:
            if is_integrity_error(exc):
                raise ValueError(f"Role {role.name!r} already exists.") from exc
            raise
        return _copy_role(role)

    async def delete(self, role_id: str) -> bool:
        deleted = (
            await RoleTable.delete().where(RoleTable.id == role_id).returning(RoleTable.id).run()
        )
        return len(deleted) > 0


class PiccoloUserRoleStore(_Base):
    async def get_roles(self, user_id: str, tenant_id: str | None) -> list[str]:
        rows = (
            await UserRoleTable.select(UserRoleTable.role_name)
            .where(
                UserRoleTable.user_id == user_id,
                UserRoleTable.tenant_key == tenant_key(tenant_id),
            )
            .order_by(UserRoleTable.id)
            .run()
        )
        return [r["role_name"] for r in rows]

    async def set_roles(self, user_id: str, tenant_id: str | None, roles: Collection[str]) -> None:
        await self.delete_all_for_user(user_id, tenant_id)
        rows = [
            UserRoleTable(
                user_id=user_id,
                tenant_id=tenant_id,
                tenant_key=tenant_key(tenant_id),
                role_name=r,
                unique_key=user_role_unique_key(user_id, tenant_id, r),
            )
            for r in dict.fromkeys(roles)
        ]
        if rows:
            await UserRoleTable.insert(*rows).run()

    async def delete_all_for_user(self, user_id: str, tenant_id: str | None) -> None:
        await (
            UserRoleTable.delete()
            .where(
                UserRoleTable.user_id == user_id,
                UserRoleTable.tenant_key == tenant_key(tenant_id),
            )
            .run()
        )

    async def remove_role_from_all_users(self, role_name: str, tenant_id: str | None) -> None:
        await (
            UserRoleTable.delete()
            .where(
                UserRoleTable.role_name == role_name,
                UserRoleTable.tenant_key == tenant_key(tenant_id),
            )
            .run()
        )

    async def rename_role(self, old_name: str, new_name: str, tenant_id: str | None) -> None:
        key = tenant_key(tenant_id)
        rows = (
            await UserRoleTable.select(
                UserRoleTable.id, UserRoleTable.user_id, UserRoleTable.role_name
            )
            .where(
                UserRoleTable.tenant_key == key,
                UserRoleTable.role_name.is_in([old_name, new_name]),
            )
            .run()
        )
        holders = {r["user_id"] for r in rows if r["role_name"] == new_name}
        for row in rows:
            if row["role_name"] != old_name:
                continue
            if row["user_id"] in holders:
                # The user already holds the new name: drop the old row (avoids a clash).
                await UserRoleTable.delete().where(UserRoleTable.id == row["id"]).run()
            else:
                await (
                    UserRoleTable.update(
                        {
                            UserRoleTable.role_name: new_name,
                            UserRoleTable.unique_key: user_role_unique_key(
                                row["user_id"], tenant_id, new_name
                            ),
                        }
                    )
                    .where(UserRoleTable.id == row["id"])
                    .run()
                )
