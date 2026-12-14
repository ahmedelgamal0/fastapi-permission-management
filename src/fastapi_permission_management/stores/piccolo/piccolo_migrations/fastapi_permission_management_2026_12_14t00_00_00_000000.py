from __future__ import annotations

from typing import Any

from piccolo.apps.migrations.auto.migration_manager import MigrationManager
from piccolo.columns.column_types import Boolean, Serial, Varchar
from piccolo.columns.indexes import IndexMethod

ID = "2026-12-14T00:00:00:000000"
VERSION = "1.40.0"
DESCRIPTION = "Create the role, user-role and permission grant tables."


def _params(**overrides: Any) -> dict[str, Any]:
    params: dict[str, Any] = {
        "null": False,
        "primary_key": False,
        "unique": False,
        "index": False,
        "index_method": IndexMethod.btree,
        "choices": None,
        "db_column_name": None,
        "secret": False,
    }
    params.update(overrides)
    return params


def _varchar(length: int, **overrides: Any) -> dict[str, Any]:
    return _params(length=length, default="", **overrides)


async def forwards() -> MigrationManager:
    manager = MigrationManager(
        migration_id=ID, app_name="fastapi_permission_management", description=DESCRIPTION
    )

    def add(
        table: str, tablename: str, name: str, column_class: Any, params: dict[str, Any]
    ) -> None:
        manager.add_column(
            table_class_name=table,
            tablename=tablename,
            column_name=name,
            db_column_name=name,
            column_class_name=column_class.__name__,
            column_class=column_class,
            params=params,
        )

    # perm_roles
    manager.add_table(class_name="RoleTable", tablename="perm_roles", schema=None, columns=None)
    role = ("RoleTable", "perm_roles")
    add(*role, "id", Varchar, _varchar(36, primary_key=True))
    add(*role, "name", Varchar, _varchar(256))
    add(*role, "tenant_id", Varchar, {**_varchar(64, null=True), "default": None})
    add(*role, "tenant_key", Varchar, _varchar(66, index=True))
    add(*role, "is_static", Boolean, _params(default=False))
    add(*role, "is_default", Boolean, _params(default=False))
    add(*role, "is_public", Boolean, _params(default=False))
    add(*role, "unique_key", Varchar, _varchar(1024, unique=True))

    # perm_user_roles
    manager.add_table(
        class_name="UserRoleTable", tablename="perm_user_roles", schema=None, columns=None
    )
    user_role = ("UserRoleTable", "perm_user_roles")
    add(*user_role, "id", Serial, _params(primary_key=True, default=None))
    add(*user_role, "user_id", Varchar, _varchar(128))
    add(*user_role, "tenant_id", Varchar, {**_varchar(64, null=True), "default": None})
    add(*user_role, "tenant_key", Varchar, _varchar(66))
    add(*user_role, "role_name", Varchar, _varchar(256))
    add(*user_role, "unique_key", Varchar, _varchar(1024, unique=True))

    # perm_grants
    manager.add_table(
        class_name="PermissionGrantTable", tablename="perm_grants", schema=None, columns=None
    )
    grant = ("PermissionGrantTable", "perm_grants")
    add(*grant, "id", Serial, _params(primary_key=True, default=None))
    add(*grant, "name", Varchar, _varchar(256))
    add(*grant, "provider_name", Varchar, _varchar(64))
    add(*grant, "provider_key", Varchar, _varchar(128))
    add(*grant, "tenant_id", Varchar, {**_varchar(64, null=True), "default": None})
    add(*grant, "tenant_key", Varchar, _varchar(66))
    add(*grant, "unique_key", Varchar, _varchar(1024, unique=True))

    return manager
