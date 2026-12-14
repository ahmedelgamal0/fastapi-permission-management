"""Piccolo tables for roles, user-role assignments and permission grants.

``tenant_id`` is NULL for the host. NULLs are not equal in a unique index and Piccolo has no
composite unique constraints, so every uniqueness rule is enforced by one ``unique_key`` column
(``UNIQUE``, NOT NULL): the JSON encoding of the identifying fields, with :func:`tenant_key`
standing in for the tenant (``"host"`` for the host, ``"t:<tenant_id>"`` otherwise). The stores
fill it in; use the ``*_unique_key`` helpers if you write rows yourself.

The tables use the engine Piccolo finds through ``PICCOLO_CONF`` (your ``piccolo_conf.py``).
"""

from __future__ import annotations

import json

from piccolo.columns import Boolean, Serial, Varchar
from piccolo.table import Table

_NAME_LEN = 256
_KEY_LEN = 1024


def tenant_key(tenant_id: str | None) -> str:
    """The value of the ``tenant_key`` column for ``tenant_id`` (``None`` is the host)."""
    return "host" if tenant_id is None else f"t:{tenant_id}"


def role_unique_key(name: str, tenant_id: str | None) -> str:
    return json.dumps([name, tenant_key(tenant_id)])


def user_role_unique_key(user_id: str, tenant_id: str | None, role_name: str) -> str:
    return json.dumps([user_id, tenant_key(tenant_id), role_name])


def grant_unique_key(
    name: str, provider_name: str, provider_key: str, tenant_id: str | None
) -> str:
    return json.dumps([name, provider_name, provider_key, tenant_key(tenant_id)])


class RoleTable(Table, tablename="perm_roles"):
    id = Varchar(length=36, primary_key=True)
    name = Varchar(length=_NAME_LEN)
    tenant_id = Varchar(length=64, null=True)
    tenant_key = Varchar(length=66, index=True)
    is_static = Boolean(default=False)
    is_default = Boolean(default=False)
    is_public = Boolean(default=False)
    unique_key = Varchar(length=_KEY_LEN, unique=True)


class UserRoleTable(Table, tablename="perm_user_roles"):
    id = Serial(primary_key=True)
    user_id = Varchar(length=128)
    tenant_id = Varchar(length=64, null=True)
    tenant_key = Varchar(length=66)
    role_name = Varchar(length=_NAME_LEN)
    unique_key = Varchar(length=_KEY_LEN, unique=True)


class PermissionGrantTable(Table, tablename="perm_grants"):
    id = Serial(primary_key=True)
    name = Varchar(length=_NAME_LEN)
    provider_name = Varchar(length=64)
    provider_key = Varchar(length=128)
    tenant_id = Varchar(length=64, null=True)
    tenant_key = Varchar(length=66)
    unique_key = Varchar(length=_KEY_LEN, unique=True)


TABLES: tuple[type[Table], ...] = (RoleTable, UserRoleTable, PermissionGrantTable)
