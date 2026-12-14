"""Piccolo ORM backend (``pip install "fastapi-permission-management[piccolo]"``)."""

from fastapi_permission_management.stores.piccolo.backend import (
    PiccoloBackend,
    PiccoloSession,
    transaction_session,
)
from fastapi_permission_management.stores.piccolo.models import (
    TABLES,
    PermissionGrantTable,
    RoleTable,
    UserRoleTable,
    tenant_key,
)
from fastapi_permission_management.stores.piccolo.stores import (
    PiccoloPermissionGrantStore,
    PiccoloRoleStore,
    PiccoloUserRoleStore,
)

#: Add this to the app's ``AppRegistry`` so ``piccolo migrations forwards`` creates the tables.
APP_MODULE = "fastapi_permission_management.stores.piccolo.piccolo_app"

__all__ = [
    "APP_MODULE",
    "TABLES",
    "PermissionGrantTable",
    "PiccoloBackend",
    "PiccoloPermissionGrantStore",
    "PiccoloRoleStore",
    "PiccoloSession",
    "PiccoloUserRoleStore",
    "RoleTable",
    "UserRoleTable",
    "tenant_key",
    "transaction_session",
]
