"""Tortoise ORM backend (``pip install "fastapi-permission-management[tortoise]"``)."""

from fastapi_permission_management.stores.tortoise.backend import (
    TortoiseBackend,
    TortoiseSession,
    transaction_session,
)
from fastapi_permission_management.stores.tortoise.models import (
    PermissionGrantModel,
    RoleModel,
    UserRoleModel,
    tenant_key,
)
from fastapi_permission_management.stores.tortoise.stores import (
    TortoisePermissionGrantStore,
    TortoiseRoleStore,
    TortoiseUserRoleStore,
)

#: Add this to the app's Tortoise ``modules`` so the three models are registered.
MODELS_MODULE = "fastapi_permission_management.stores.tortoise.models"

__all__ = [
    "MODELS_MODULE",
    "PermissionGrantModel",
    "RoleModel",
    "TortoiseBackend",
    "TortoisePermissionGrantStore",
    "TortoiseRoleStore",
    "TortoiseSession",
    "TortoiseUserRoleStore",
    "UserRoleModel",
    "tenant_key",
    "transaction_session",
]
