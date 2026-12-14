"""MongoDB backend using Beanie (``pip install "fastapi-permission-management[beanie]"``)."""

from fastapi_permission_management.stores.beanie.backend import (
    BeanieBackend,
    BeanieSession,
    transaction_session,
)
from fastapi_permission_management.stores.beanie.documents import (
    PermissionGrantDocument,
    RoleDocument,
    UserRoleDocument,
    document_models,
)
from fastapi_permission_management.stores.beanie.stores import (
    BeaniePermissionGrantStore,
    BeanieRoleStore,
    BeanieUserRoleStore,
)

__all__ = [
    "BeanieBackend",
    "BeaniePermissionGrantStore",
    "BeanieRoleStore",
    "BeanieSession",
    "BeanieUserRoleStore",
    "PermissionGrantDocument",
    "RoleDocument",
    "UserRoleDocument",
    "document_models",
    "transaction_session",
]
