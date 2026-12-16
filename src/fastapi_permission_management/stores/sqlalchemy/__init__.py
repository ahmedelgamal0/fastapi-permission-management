"""SQLAlchemy 2.0 async backend."""

try:
    import sqlalchemy as _sqlalchemy  # noqa: F401
except ImportError as exc:
    raise ImportError(
        "SqlAlchemyBackend needs SQLAlchemy: "
        'pip install "fastapi-permission-management[sqlalchemy]"'
    ) from exc

from fastapi_permission_management.stores.sqlalchemy.backend import (
    SqlAlchemyBackend,
    SqlAlchemySession,
)
from fastapi_permission_management.stores.sqlalchemy.models import (
    PermissionGrantModel,
    RoleModel,
    UserRoleModel,
    merge_metadata,
    metadata,
)
from fastapi_permission_management.stores.sqlalchemy.stores import (
    SqlAlchemyPermissionGrantStore,
    SqlAlchemyRoleStore,
    SqlAlchemyUserRoleStore,
    create_all,
)

__all__ = [
    "PermissionGrantModel",
    "RoleModel",
    "SqlAlchemyBackend",
    "SqlAlchemyPermissionGrantStore",
    "SqlAlchemyRoleStore",
    "SqlAlchemySession",
    "SqlAlchemyUserRoleStore",
    "UserRoleModel",
    "create_all",
    "merge_metadata",
    "metadata",
]
