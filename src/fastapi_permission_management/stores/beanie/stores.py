"""Beanie implementations of the store protocols.

``session`` is an optional MongoDB client session. With a session that has a transaction
open (see :func:`~fastapi_permission_management.stores.beanie.transaction_session`), every
write joins it and is atomic; with ``None`` every write is applied immediately.
"""

from __future__ import annotations

from collections.abc import Collection
from typing import Any

from beanie import PydanticObjectId
from bson.errors import InvalidId
from pymongo.errors import DuplicateKeyError

from fastapi_permission_management.stores.base import PermissionGrant, Role
from fastapi_permission_management.stores.beanie.documents import (
    PermissionGrantDocument,
    RoleDocument,
    UserRoleDocument,
)


def _deleted(result: Any) -> int:
    return int(getattr(result, "deleted_count", 0) or 0)


def _object_id(value: str) -> PydanticObjectId | None:
    try:
        return PydanticObjectId(value)
    except (InvalidId, TypeError):
        return None


class BeaniePermissionGrantStore:
    def __init__(self, session: Any = None) -> None:
        self._session = session

    @staticmethod
    def _match(grant: PermissionGrant) -> dict[str, Any]:
        return {
            "name": grant.name,
            "provider_name": grant.provider_name,
            "provider_key": grant.provider_key,
            "tenant_id": grant.tenant_id,  # None matches null, i.e. the host
        }

    async def get_grants(
        self, provider_name: str, provider_key: str, tenant_id: str | None
    ) -> list[PermissionGrant]:
        docs = await (
            PermissionGrantDocument.find(
                {
                    "provider_name": provider_name,
                    "provider_key": provider_key,
                    "tenant_id": tenant_id,
                },
                session=self._session,
            )
            .sort("name")
            .to_list()
        )
        return [PermissionGrant(d.name, provider_name, provider_key, tenant_id) for d in docs]

    async def is_granted(
        self, name: str, provider_name: str, provider_key: str, tenant_id: str | None
    ) -> bool:
        found = await PermissionGrantDocument.find_one(
            self._match(PermissionGrant(name, provider_name, provider_key, tenant_id)),
            session=self._session,
        )
        return found is not None

    async def get_granted_names(
        self,
        names: Collection[str],
        provider_name: str,
        provider_key: str,
        tenant_id: str | None,
    ) -> set[str]:
        if not names:
            return set()
        docs = await PermissionGrantDocument.find(
            {
                "name": {"$in": list(names)},
                "provider_name": provider_name,
                "provider_key": provider_key,
                "tenant_id": tenant_id,
            },
            session=self._session,
        ).to_list()
        return {d.name for d in docs}

    async def add(self, grant: PermissionGrant) -> bool:
        if await self.is_granted(
            grant.name, grant.provider_name, grant.provider_key, grant.tenant_id
        ):
            return False
        try:
            await PermissionGrantDocument(
                name=grant.name,
                provider_name=grant.provider_name,
                provider_key=grant.provider_key,
                tenant_id=grant.tenant_id,
            ).insert(session=self._session)
        except DuplicateKeyError:  # a concurrent insert won; note it aborts an open transaction
            return False
        return True

    async def delete(self, grant: PermissionGrant) -> bool:
        result = await PermissionGrantDocument.find(
            self._match(grant), session=self._session
        ).delete(session=self._session)
        return _deleted(result) > 0

    async def delete_all_for_provider(
        self, provider_name: str, provider_key: str, tenant_id: str | None
    ) -> int:
        result = await PermissionGrantDocument.find(
            {"provider_name": provider_name, "provider_key": provider_key, "tenant_id": tenant_id},
            session=self._session,
        ).delete(session=self._session)
        return _deleted(result)


def _to_role(doc: RoleDocument) -> Role:
    return Role(
        name=doc.name,
        tenant_id=doc.tenant_id,
        is_static=doc.is_static,
        is_default=doc.is_default,
        is_public=doc.is_public,
        id=str(doc.id),
    )


class BeanieRoleStore:
    def __init__(self, session: Any = None) -> None:
        self._session = session

    async def _name_taken(self, name: str, tenant_id: str | None, exclude: Any | None) -> bool:
        query: dict[str, Any] = {"name": name, "tenant_id": tenant_id}
        if exclude is not None:
            query["_id"] = {"$ne": exclude}
        return await RoleDocument.find_one(query, session=self._session) is not None

    async def get(self, role_id: str) -> Role | None:
        oid = _object_id(role_id)
        if oid is None:
            return None
        doc = await RoleDocument.get(oid, session=self._session)
        return _to_role(doc) if doc else None

    async def get_by_name(self, name: str, tenant_id: str | None) -> Role | None:
        doc = await RoleDocument.find_one(
            {"name": name, "tenant_id": tenant_id}, session=self._session
        )
        return _to_role(doc) if doc else None

    async def get_existing_names(self, names: Collection[str], tenant_id: str | None) -> set[str]:
        if not names:
            return set()
        docs = await RoleDocument.find(
            {"name": {"$in": list(names)}, "tenant_id": tenant_id}, session=self._session
        ).to_list()
        return {d.name for d in docs}

    async def list_default(self, tenant_id: str | None) -> list[Role]:
        docs = await (
            RoleDocument.find({"is_default": True, "tenant_id": tenant_id}, session=self._session)
            .sort("name")
            .to_list()
        )
        return [_to_role(d) for d in docs]

    async def list(self, tenant_id: str | None) -> list[Role]:
        docs = await (
            RoleDocument.find({"tenant_id": tenant_id}, session=self._session)
            .sort("name")
            .to_list()
        )
        return [_to_role(d) for d in docs]

    async def add(self, role: Role) -> Role:
        """Create a role. MongoDB assigns the id (an ``ObjectId``), returned as ``str``."""
        if await self._name_taken(role.name, role.tenant_id, None):
            raise ValueError(f"Role {role.name!r} already exists.")
        doc = RoleDocument(
            name=role.name,
            tenant_id=role.tenant_id,
            is_static=role.is_static,
            is_default=role.is_default,
            is_public=role.is_public,
        )
        try:
            await doc.insert(session=self._session)
        except DuplicateKeyError as exc:
            raise ValueError(f"Role {role.name!r} already exists.") from exc
        return _to_role(doc)

    async def update(self, role: Role) -> Role:
        oid = _object_id(role.id)
        doc = await RoleDocument.get(oid, session=self._session) if oid is not None else None
        if doc is None:
            raise KeyError(role.id)
        if await self._name_taken(role.name, role.tenant_id, oid):
            raise ValueError(f"Role {role.name!r} already exists.")
        doc.name = role.name
        doc.tenant_id = role.tenant_id
        doc.is_static = role.is_static
        doc.is_default = role.is_default
        doc.is_public = role.is_public
        try:
            await doc.replace(session=self._session)
        except DuplicateKeyError as exc:
            raise ValueError(f"Role {role.name!r} already exists.") from exc
        return _to_role(doc)

    async def delete(self, role_id: str) -> bool:
        oid = _object_id(role_id)
        if oid is None:
            return False
        result = await RoleDocument.find({"_id": oid}, session=self._session).delete(
            session=self._session
        )
        return _deleted(result) > 0


class BeanieUserRoleStore:
    def __init__(self, session: Any = None) -> None:
        self._session = session

    async def get_roles(self, user_id: str, tenant_id: str | None) -> list[str]:
        docs = await (
            UserRoleDocument.find(
                {"user_id": user_id, "tenant_id": tenant_id}, session=self._session
            )
            .sort("_id")  # ObjectIds grow with insertion time: assignment order
            .to_list()
        )
        return [d.role_name for d in docs]

    async def set_roles(self, user_id: str, tenant_id: str | None, roles: Collection[str]) -> None:
        await self.delete_all_for_user(user_id, tenant_id)
        docs = [
            UserRoleDocument(user_id=user_id, tenant_id=tenant_id, role_name=r)
            for r in dict.fromkeys(roles)
        ]
        if docs:
            await UserRoleDocument.insert_many(docs, session=self._session)

    async def delete_all_for_user(self, user_id: str, tenant_id: str | None) -> None:
        await UserRoleDocument.find(
            {"user_id": user_id, "tenant_id": tenant_id}, session=self._session
        ).delete(session=self._session)

    async def remove_role_from_all_users(self, role_name: str, tenant_id: str | None) -> None:
        await UserRoleDocument.find(
            {"role_name": role_name, "tenant_id": tenant_id}, session=self._session
        ).delete(session=self._session)

    async def rename_role(self, old_name: str, new_name: str, tenant_id: str | None) -> None:
        # Drop old rows of users who already hold the new name (avoids a unique violation).
        holders = [
            d.user_id
            for d in await UserRoleDocument.find(
                {"role_name": new_name, "tenant_id": tenant_id}, session=self._session
            ).to_list()
        ]
        if holders:
            await UserRoleDocument.find(
                {"role_name": old_name, "tenant_id": tenant_id, "user_id": {"$in": holders}},
                session=self._session,
            ).delete(session=self._session)
        await UserRoleDocument.find(
            {"role_name": old_name, "tenant_id": tenant_id}, session=self._session
        ).update({"$set": {"role_name": new_name}}, session=self._session)
