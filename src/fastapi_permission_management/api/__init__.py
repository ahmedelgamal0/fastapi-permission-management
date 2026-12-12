"""The optional management API."""

from fastapi_permission_management.api.permissions import (
    PermissionManagementPermissionNames,
    PermissionManagementPermissions,
)
from fastapi_permission_management.api.router import get_permissions_router

__all__ = [
    "PermissionManagementPermissionNames",
    "PermissionManagementPermissions",
    "get_permissions_router",
]
