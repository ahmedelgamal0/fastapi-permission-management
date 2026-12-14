"""Permissions protecting the management API itself."""

from __future__ import annotations

from fastapi_permission_management.definitions import (
    PermissionDefinitionContext,
    PermissionDefinitionProvider,
)


class PermissionManagementPermissionNames:
    """Constants for the built-in permission names."""

    GROUP = "PermissionManagement"
    ROLES = "PermissionManagement.Roles"
    ROLES_CREATE = "PermissionManagement.Roles.Create"
    ROLES_UPDATE = "PermissionManagement.Roles.Update"
    ROLES_DELETE = "PermissionManagement.Roles.Delete"
    GRANTS = "PermissionManagement.Grants"
    API_KEYS = "PermissionManagement.ApiKeys"
    API_KEYS_CREATE = "PermissionManagement.ApiKeys.Create"
    API_KEYS_REVOKE = "PermissionManagement.ApiKeys.Revoke"


class PermissionManagementPermissions(PermissionDefinitionProvider):
    """Defines the permissions guarding every management endpoint.

    ``setup_permissions`` registers it automatically.
    """

    def define(self, ctx: PermissionDefinitionContext) -> None:
        names = PermissionManagementPermissionNames
        group = ctx.add_group(names.GROUP, display_name="Permission management")
        roles = group.add_permission(names.ROLES, display_name="Role management")
        roles.add_child(names.ROLES_CREATE, display_name="Create roles")
        roles.add_child(names.ROLES_UPDATE, display_name="Update roles")
        roles.add_child(names.ROLES_DELETE, display_name="Delete roles")
        group.add_permission(names.GRANTS, display_name="Change permissions")
        keys = group.add_permission(names.API_KEYS, display_name="API key management")
        keys.add_child(names.API_KEYS_CREATE, display_name="Create API keys")
        keys.add_child(names.API_KEYS_REVOKE, display_name="Revoke API keys")
