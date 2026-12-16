"""ABP-style roles and permissions for FastAPI."""

from importlib.metadata import PackageNotFoundError, version
from typing import TYPE_CHECKING, Any

from fastapi_permission_management.api import (
    PermissionManagementPermissionNames,
    PermissionManagementPermissions,
    get_permissions_router,
)
from fastapi_permission_management.cache import (
    InMemoryPermissionCache,
    PermissionCache,
    RedisPermissionCache,
)
from fastapi_permission_management.checker import PermissionChecker
from fastapi_permission_management.decorators import permission_required
from fastapi_permission_management.definition_manager import PermissionDefinitionManager
from fastapi_permission_management.definitions import (
    MultiTenancySide,
    PermissionDefinition,
    PermissionDefinitionContext,
    PermissionDefinitionProvider,
    PermissionGroup,
)
from fastapi_permission_management.dependencies import (
    get_permission_checker,
    require_any_permission,
    require_permission,
)
from fastapi_permission_management.events import (
    ApiKeyCreated,
    ApiKeyRevoked,
    EventBuffer,
    EventDispatcher,
    EventHandler,
    PermissionEvent,
    PermissionGranted,
    PermissionRevoked,
    RoleCreated,
    RoleDeleted,
    RoleUpdated,
    UserRolesChanged,
)
from fastapi_permission_management.exceptions import (
    DuplicatePermissionError,
    PermissionManagementError,
    PermissionNotDefinedError,
    PermissionSideMismatchError,
    RoutePermissionError,
)
from fastapi_permission_management.manager import (
    GrantedProvider,
    PermissionGrantInfo,
    PermissionManager,
)
from fastapi_permission_management.principal import CurrentPrincipal
from fastapi_permission_management.principals import first_principal
from fastapi_permission_management.seed import PermissionDataSeeder, SeedResult
from fastapi_permission_management.setup import PermissionsModule, setup_permissions
from fastapi_permission_management.stores import (
    InMemoryBackend,
    InMemoryPermissionGrantStore,
    InMemoryRoleStore,
    InMemoryUserRoleStore,
    PermissionGrant,
    PermissionGrantStore,
    Role,
    RoleStore,
    StorageBackend,
    UserRoleStore,
)
from fastapi_permission_management.value_providers import (
    ClientPermissionValueProvider,
    PermissionGrantResult,
    PermissionValueProvider,
    RolePermissionValueProvider,
    UserPermissionValueProvider,
)

if TYPE_CHECKING:
    from fastapi_permission_management.stores.beanie import BeanieBackend
    from fastapi_permission_management.stores.piccolo import PiccoloBackend
    from fastapi_permission_management.stores.sqlalchemy import SqlAlchemyBackend
    from fastapi_permission_management.stores.tortoise import TortoiseBackend


def __getattr__(name: str) -> Any:
    # Lazy so that importing the package never imports SQLAlchemy (it is an optional
    # extra); only touching ``SqlAlchemyBackend`` does.
    if name == "SqlAlchemyBackend":
        from fastapi_permission_management.stores.sqlalchemy import SqlAlchemyBackend

        return SqlAlchemyBackend
    if name == "BeanieBackend":
        from fastapi_permission_management.stores.beanie import BeanieBackend

        return BeanieBackend
    if name == "TortoiseBackend":
        from fastapi_permission_management.stores.tortoise import TortoiseBackend

        return TortoiseBackend
    if name == "PiccoloBackend":
        from fastapi_permission_management.stores.piccolo import PiccoloBackend

        return PiccoloBackend
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted({*globals(), *__all__})


try:
    __version__ = version("fastapi-permission-management")
except PackageNotFoundError:  # pragma: no cover - running from a source tree without install
    __version__ = "0.0.0"

__all__ = [
    "ApiKeyCreated",
    "ApiKeyRevoked",
    "BeanieBackend",
    "ClientPermissionValueProvider",
    "CurrentPrincipal",
    "DuplicatePermissionError",
    "EventBuffer",
    "EventDispatcher",
    "EventHandler",
    "GrantedProvider",
    "InMemoryBackend",
    "InMemoryPermissionCache",
    "InMemoryPermissionGrantStore",
    "InMemoryRoleStore",
    "InMemoryUserRoleStore",
    "MultiTenancySide",
    "PermissionCache",
    "PermissionChecker",
    "PermissionDataSeeder",
    "PermissionDefinition",
    "PermissionDefinitionContext",
    "PermissionDefinitionManager",
    "PermissionDefinitionProvider",
    "PermissionEvent",
    "PermissionGrant",
    "PermissionGrantInfo",
    "PermissionGrantResult",
    "PermissionGrantStore",
    "PermissionGranted",
    "PermissionGroup",
    "PermissionManagementError",
    "PermissionManagementPermissionNames",
    "PermissionManagementPermissions",
    "PermissionManager",
    "PermissionNotDefinedError",
    "PermissionRevoked",
    "PermissionSideMismatchError",
    "PermissionValueProvider",
    "PermissionsModule",
    "PiccoloBackend",
    "RedisPermissionCache",
    "Role",
    "RoleCreated",
    "RoleDeleted",
    "RolePermissionValueProvider",
    "RoleStore",
    "RoleUpdated",
    "RoutePermissionError",
    "SeedResult",
    "SqlAlchemyBackend",
    "StorageBackend",
    "TortoiseBackend",
    "UserPermissionValueProvider",
    "UserRoleStore",
    "UserRolesChanged",
    "__version__",
    "first_principal",
    "get_permission_checker",
    "get_permissions_router",
    "permission_required",
    "require_any_permission",
    "require_permission",
    "setup_permissions",
]
