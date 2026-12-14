"""Tortoise models for roles, user-role assignments and permission grants.

Register this module with Tortoise (the key is your app label)::

    await Tortoise.init(
        db_url="sqlite://db.sqlite3",
        modules={
            "models": ["myapp.models", "fastapi_permission_management.stores.tortoise.models"]
        },
    )

``tenant_id`` is NULL for the host. NULLs are not equal in a unique index, so every uniqueness
rule is enforced on ``tenant_key`` instead: a NOT NULL column that is ``"host"`` for the host and
``"t:<tenant_id>"`` otherwise. Unlike a partial index this works on every database Tortoise
supports. The stores fill it in; use :func:`tenant_key` if you write rows yourself.
"""

from __future__ import annotations

from tortoise import fields, models

_NAME_LEN = 256


def tenant_key(tenant_id: str | None) -> str:
    """The value of the ``tenant_key`` column for ``tenant_id`` (``None`` is the host)."""
    return "host" if tenant_id is None else f"t:{tenant_id}"


class RoleModel(models.Model):
    id = fields.CharField(max_length=36, primary_key=True)
    name = fields.CharField(max_length=_NAME_LEN)
    tenant_id = fields.CharField(max_length=64, null=True)
    tenant_key = fields.CharField(max_length=66)
    is_static = fields.BooleanField(default=False)
    is_default = fields.BooleanField(default=False)
    is_public = fields.BooleanField(default=False)

    class Meta:
        table = "perm_roles"
        unique_together = (("name", "tenant_key"),)


class UserRoleModel(models.Model):
    id = fields.IntField(primary_key=True)
    user_id = fields.CharField(max_length=128)
    tenant_id = fields.CharField(max_length=64, null=True)
    tenant_key = fields.CharField(max_length=66)
    role_name = fields.CharField(max_length=_NAME_LEN)

    class Meta:
        table = "perm_user_roles"
        unique_together = (("user_id", "tenant_key", "role_name"),)
        indexes = (("role_name", "tenant_key"),)


class PermissionGrantModel(models.Model):
    id = fields.IntField(primary_key=True)
    name = fields.CharField(max_length=_NAME_LEN)
    provider_name = fields.CharField(max_length=64)
    provider_key = fields.CharField(max_length=128)
    tenant_id = fields.CharField(max_length=64, null=True)
    tenant_key = fields.CharField(max_length=66)

    class Meta:
        table = "perm_grants"
        unique_together = (("name", "provider_name", "provider_key", "tenant_key"),)
        indexes = (("provider_name", "provider_key", "tenant_key"),)
