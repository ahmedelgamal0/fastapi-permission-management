"""ABP-style roles and permissions for FastAPI."""

from importlib.metadata import PackageNotFoundError, version

from fastapi_permission_management.definition_manager import PermissionDefinitionManager
from fastapi_permission_management.definitions import (
    MultiTenancySide,
    PermissionDefinition,
    PermissionDefinitionContext,
    PermissionDefinitionProvider,
    PermissionGroup,
)
from fastapi_permission_management.exceptions import (
    DuplicatePermissionError,
    PermissionManagementError,
    PermissionNotDefinedError,
)
from fastapi_permission_management.stores import (
    InMemoryPermissionGrantStore,
    InMemoryRoleStore,
    InMemoryUserRoleStore,
    PermissionGrant,
    PermissionGrantStore,
    Role,
    RoleStore,
    UserRoleStore,
)

try:
    __version__ = version("fastapi-permission-management")
except PackageNotFoundError:  # pragma: no cover - running from a source tree without install
    __version__ = "0.0.0"

__all__ = [
    "DuplicatePermissionError",
    "InMemoryPermissionGrantStore",
    "InMemoryRoleStore",
    "InMemoryUserRoleStore",
    "MultiTenancySide",
    "PermissionDefinition",
    "PermissionDefinitionContext",
    "PermissionDefinitionManager",
    "PermissionDefinitionProvider",
    "PermissionGrant",
    "PermissionGrantStore",
    "PermissionGroup",
    "PermissionManagementError",
    "PermissionNotDefinedError",
    "Role",
    "RoleStore",
    "UserRoleStore",
    "__version__",
]
