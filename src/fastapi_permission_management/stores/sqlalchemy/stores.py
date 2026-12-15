"""Async SQLAlchemy implementations of the store protocols.

The stores take an ``AsyncSession`` and only ``flush``: the caller owns the transaction and
decides when to commit.
"""

from __future__ import annotations

from collections.abc import Collection
from typing import Any

from sqlalchemy import ColumnElement, delete, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine, AsyncSession

from fastapi_permission_management.stores.base import PermissionGrant, Role
from fastapi_permission_management.stores.sqlalchemy.models import (
    PermissionGrantModel,
    RoleModel,
    UserRoleModel,
    metadata,
)


def _tenant_is(column: Any, tenant_id: str | None) -> ColumnElement[bool]:
    """``column = tenant_id``, or ``IS NULL`` for the host (NULL never equals NULL in SQL)."""
    clause: ColumnElement[bool] = column.is_(None) if tenant_id is None else column == tenant_id
    return clause


async def create_all(bind: AsyncEngine | AsyncConnection) -> None:
    """Create the permission tables if they do not exist (quick starts and tests)."""
    if isinstance(bind, AsyncEngine):
        async with bind.begin() as conn:
            await conn.run_sync(metadata.create_all)
    else:
        await bind.run_sync(metadata.create_all)


class SqlAlchemyPermissionGrantStore:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    @staticmethod
    def _match(grant: PermissionGrant) -> list[ColumnElement[bool]]:
        return [
            PermissionGrantModel.name == grant.name,
            PermissionGrantModel.provider_name == grant.provider_name,
            PermissionGrantModel.provider_key == grant.provider_key,
            _tenant_is(PermissionGrantModel.tenant_id, grant.tenant_id),
        ]

    async def get_grants(
        self, provider_name: str, provider_key: str, tenant_id: str | None
    ) -> list[PermissionGrant]:
        result = await self._session.execute(
            select(PermissionGrantModel.name)
            .where(
                PermissionGrantModel.provider_name == provider_name,
                PermissionGrantModel.provider_key == provider_key,
                _tenant_is(PermissionGrantModel.tenant_id, tenant_id),
            )
            .order_by(PermissionGrantModel.name)
        )
        return [
            PermissionGrant(n, provider_name, provider_key, tenant_id) for n in result.scalars()
        ]

    async def is_granted(
        self, name: str, provider_name: str, provider_key: str, tenant_id: str | None
    ) -> bool:
        grant = PermissionGrant(name, provider_name, provider_key, tenant_id)
        result = await self._session.execute(
            select(PermissionGrantModel.id).where(*self._match(grant)).limit(1)
        )
        return result.first() is not None

    async def get_granted_names(
        self,
        names: Collection[str],
        provider_name: str,
        provider_key: str,
        tenant_id: str | None,
    ) -> set[str]:
        if not names:
            return set()
        result = await self._session.execute(
            select(PermissionGrantModel.name).where(
                PermissionGrantModel.name.in_(list(names)),
                PermissionGrantModel.provider_name == provider_name,
                PermissionGrantModel.provider_key == provider_key,
                _tenant_is(PermissionGrantModel.tenant_id, tenant_id),
            )
        )
        return set(result.scalars())

    async def add(self, grant: PermissionGrant) -> bool:
        if await self.is_granted(
            grant.name, grant.provider_name, grant.provider_key, grant.tenant_id
        ):
            return False
        try:
            # SAVEPOINT: a concurrent insert must not poison the caller's transaction.
            async with self._session.begin_nested():
                self._session.add(
                    PermissionGrantModel(
                        name=grant.name,
                        provider_name=grant.provider_name,
                        provider_key=grant.provider_key,
                        tenant_id=grant.tenant_id,
                    )
                )
        except IntegrityError:
            return False
        return True

    async def delete(self, grant: PermissionGrant) -> bool:
        result = await self._session.execute(
            delete(PermissionGrantModel).where(*self._match(grant))
        )
        return bool(result.rowcount)  # type: ignore[attr-defined]

    async def delete_all_for_provider(
        self, provider_name: str, provider_key: str, tenant_id: str | None
    ) -> int:
        result = await self._session.execute(
            delete(PermissionGrantModel).where(
                PermissionGrantModel.provider_name == provider_name,
                PermissionGrantModel.provider_key == provider_key,
                _tenant_is(PermissionGrantModel.tenant_id, tenant_id),
            )
        )
        await self._session.flush()
        return int(result.rowcount)  # type: ignore[attr-defined]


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


class SqlAlchemyRoleStore:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def _name_taken(self, name: str, tenant_id: str | None, exclude_id: str | None) -> bool:
        stmt = select(RoleModel.id).where(
            RoleModel.name == name, _tenant_is(RoleModel.tenant_id, tenant_id)
        )
        if exclude_id is not None:
            stmt = stmt.where(RoleModel.id != exclude_id)
        return (await self._session.execute(stmt.limit(1))).first() is not None

    async def get(self, role_id: str) -> Role | None:
        row = await self._session.get(RoleModel, role_id)
        return _to_role(row) if row else None

    async def get_by_name(self, name: str, tenant_id: str | None) -> Role | None:
        result = await self._session.execute(
            select(RoleModel).where(
                RoleModel.name == name, _tenant_is(RoleModel.tenant_id, tenant_id)
            )
        )
        row = result.scalars().first()
        return _to_role(row) if row else None

    async def get_existing_names(self, names: Collection[str], tenant_id: str | None) -> set[str]:
        if not names:
            return set()
        result = await self._session.execute(
            select(RoleModel.name).where(
                RoleModel.name.in_(list(names)), _tenant_is(RoleModel.tenant_id, tenant_id)
            )
        )
        return set(result.scalars())

    async def list_default(self, tenant_id: str | None) -> list[Role]:
        result = await self._session.execute(
            select(RoleModel)
            .where(RoleModel.is_default.is_(True), _tenant_is(RoleModel.tenant_id, tenant_id))
            .order_by(RoleModel.name)
        )
        return [_to_role(r) for r in result.scalars()]

    async def list(self, tenant_id: str | None) -> list[Role]:
        result = await self._session.execute(
            select(RoleModel)
            .where(_tenant_is(RoleModel.tenant_id, tenant_id))
            .order_by(RoleModel.name)
        )
        return [_to_role(r) for r in result.scalars()]

    async def add(self, role: Role) -> Role:
        if await self._session.get(RoleModel, role.id) is not None or await self._name_taken(
            role.name, role.tenant_id, None
        ):
            raise ValueError(f"Role {role.name!r} already exists.")
        try:
            async with self._session.begin_nested():
                self._session.add(
                    RoleModel(
                        id=role.id,
                        name=role.name,
                        tenant_id=role.tenant_id,
                        is_static=role.is_static,
                        is_default=role.is_default,
                        is_public=role.is_public,
                    )
                )
        except IntegrityError as exc:
            raise ValueError(f"Role {role.name!r} already exists.") from exc
        return _copy_role(role)

    async def update(self, role: Role) -> Role:
        row = await self._session.get(RoleModel, role.id)
        if row is None:
            raise KeyError(role.id)
        if await self._name_taken(role.name, role.tenant_id, role.id):
            raise ValueError(f"Role {role.name!r} already exists.")
        try:
            async with self._session.begin_nested():
                row.name = role.name
                row.tenant_id = role.tenant_id
                row.is_static = role.is_static
                row.is_default = role.is_default
                row.is_public = role.is_public
        except IntegrityError as exc:
            raise ValueError(f"Role {role.name!r} already exists.") from exc
        return _copy_role(role)

    async def delete(self, role_id: str) -> bool:
        row = await self._session.get(RoleModel, role_id)
        if row is None:
            return False
        await self._session.delete(row)
        await self._session.flush()
        return True


class SqlAlchemyUserRoleStore:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_roles(self, user_id: str, tenant_id: str | None) -> list[str]:
        result = await self._session.execute(
            select(UserRoleModel.role_name)
            .where(
                UserRoleModel.user_id == user_id,
                _tenant_is(UserRoleModel.tenant_id, tenant_id),
            )
            .order_by(UserRoleModel.id)
        )
        return list(result.scalars())

    async def set_roles(self, user_id: str, tenant_id: str | None, roles: Collection[str]) -> None:
        # Bulk DELETE executes immediately, so it precedes the INSERTs below.
        await self._session.execute(
            delete(UserRoleModel).where(
                UserRoleModel.user_id == user_id,
                _tenant_is(UserRoleModel.tenant_id, tenant_id),
            )
        )
        self._session.add_all(
            UserRoleModel(user_id=user_id, tenant_id=tenant_id, role_name=r)
            for r in dict.fromkeys(roles)
        )
        await self._session.flush()

    async def delete_all_for_user(self, user_id: str, tenant_id: str | None) -> None:
        await self._session.execute(
            delete(UserRoleModel).where(
                UserRoleModel.user_id == user_id,
                _tenant_is(UserRoleModel.tenant_id, tenant_id),
            )
        )
        await self._session.flush()

    async def remove_role_from_all_users(self, role_name: str, tenant_id: str | None) -> None:
        await self._session.execute(
            delete(UserRoleModel).where(
                UserRoleModel.role_name == role_name,
                _tenant_is(UserRoleModel.tenant_id, tenant_id),
            )
        )
        await self._session.flush()

    async def rename_role(self, old_name: str, new_name: str, tenant_id: str | None) -> None:
        # Drop old rows of users who already hold the new name (avoids a unique violation).
        holders = select(UserRoleModel.user_id).where(
            UserRoleModel.role_name == new_name, _tenant_is(UserRoleModel.tenant_id, tenant_id)
        )
        await self._session.execute(
            delete(UserRoleModel).where(
                UserRoleModel.role_name == old_name,
                _tenant_is(UserRoleModel.tenant_id, tenant_id),
                UserRoleModel.user_id.in_(holders),
            )
        )
        await self._session.execute(
            update(UserRoleModel)
            .where(
                UserRoleModel.role_name == old_name,
                _tenant_is(UserRoleModel.tenant_id, tenant_id),
            )
            .values(role_name=new_name)
        )
        await self._session.flush()
