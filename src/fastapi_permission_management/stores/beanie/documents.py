"""Beanie documents for roles, user-role assignments and permission grants.

In MongoDB ``null`` is a value in a unique index, so ``tenant_id=None`` (the host) is unique
natively: no two host roles share a name, and the same name may exist in another tenant.
``init_beanie`` creates the indexes (see :func:`document_models`).
"""

from __future__ import annotations

from typing import ClassVar

import pymongo
from beanie import Document
from pymongo import IndexModel


class PermissionGrantDocument(Document):
    name: str
    provider_name: str
    provider_key: str
    tenant_id: str | None = None

    class Settings:
        name = "perm_grants"
        indexes: ClassVar[list[IndexModel]] = [
            IndexModel(
                [
                    ("name", pymongo.ASCENDING),
                    ("provider_name", pymongo.ASCENDING),
                    ("provider_key", pymongo.ASCENDING),
                    ("tenant_id", pymongo.ASCENDING),
                ],
                unique=True,
                name="uq_perm_grants",
            ),
            # Lookups by provider: the checker's hot path.
            IndexModel(
                [
                    ("provider_name", pymongo.ASCENDING),
                    ("provider_key", pymongo.ASCENDING),
                    ("tenant_id", pymongo.ASCENDING),
                ],
                name="ix_perm_grants_provider",
            ),
        ]


class RoleDocument(Document):
    """A role. ``id`` is the Mongo ``ObjectId``; the stores expose it as ``str``."""

    name: str
    tenant_id: str | None = None
    is_static: bool = False
    is_default: bool = False
    is_public: bool = False

    class Settings:
        name = "perm_roles"
        indexes: ClassVar[list[IndexModel]] = [
            IndexModel(
                [("name", pymongo.ASCENDING), ("tenant_id", pymongo.ASCENDING)],
                unique=True,
                name="uq_perm_roles",
            ),
        ]


class UserRoleDocument(Document):
    user_id: str
    role_name: str
    tenant_id: str | None = None

    class Settings:
        name = "perm_user_roles"
        indexes: ClassVar[list[IndexModel]] = [
            IndexModel(
                [
                    ("user_id", pymongo.ASCENDING),
                    ("role_name", pymongo.ASCENDING),
                    ("tenant_id", pymongo.ASCENDING),
                ],
                unique=True,
                name="uq_perm_user_roles",
            ),
            IndexModel(
                [("role_name", pymongo.ASCENDING), ("tenant_id", pymongo.ASCENDING)],
                name="ix_perm_user_roles_role",
            ),
        ]


def document_models() -> list[type[Document]]:
    """The documents to pass to ``init_beanie(document_models=[..., *document_models()])``."""
    return [PermissionGrantDocument, RoleDocument, UserRoleDocument]
