"""Storage abstractions and the in-memory backend."""

from fastapi_permission_management.stores.backend import InMemoryBackend, StorageBackend
from fastapi_permission_management.stores.base import (
    PermissionGrant,
    PermissionGrantStore,
    Role,
    RoleStore,
    UserRoleStore,
)
from fastapi_permission_management.stores.memory import (
    InMemoryPermissionGrantStore,
    InMemoryRoleStore,
    InMemoryUserRoleStore,
)

__all__ = [
    "InMemoryBackend",
    "InMemoryPermissionGrantStore",
    "InMemoryRoleStore",
    "InMemoryUserRoleStore",
    "PermissionGrant",
    "PermissionGrantStore",
    "Role",
    "RoleStore",
    "StorageBackend",
    "UserRoleStore",
]
