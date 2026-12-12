"""SQLAlchemy tables for roles, user-role assignments and permission grants.

The tables live in their own :data:`metadata` so they never collide with an app's models.
To manage them with the app's Alembic setup, see :func:`merge_metadata`.

``tenant_id`` is NULL for the host. Because NULLs are not equal in unique indexes, every
uniqueness rule is enforced twice: a regular unique constraint covers tenant rows and a
partial unique index (``WHERE tenant_id IS NULL``) covers host rows. Partial indexes are
supported by SQLite and PostgreSQL; MySQL/MariaDB do not support them, so host-row uniqueness
is not enforced by the database there (the stores still check before inserting).
"""

from __future__ import annotations

from sqlalchemy import Boolean, Index, Integer, MetaData, String, UniqueConstraint, text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

metadata = MetaData()

_NAME_LEN = 256


class Base(DeclarativeBase):
    metadata = metadata


class RoleModel(Base):
    __tablename__ = "perm_roles"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    name: Mapped[str] = mapped_column(String(_NAME_LEN))
    tenant_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    is_static: Mapped[bool] = mapped_column(Boolean, default=False)
    is_default: Mapped[bool] = mapped_column(Boolean, default=False)
    is_public: Mapped[bool] = mapped_column(Boolean, default=False)

    __table_args__ = (
        UniqueConstraint("name", "tenant_id", name="uq_perm_roles_name_tenant"),
        Index(
            "uq_perm_roles_name_host",
            "name",
            unique=True,
            sqlite_where=text("tenant_id IS NULL"),
            postgresql_where=text("tenant_id IS NULL"),
        ),
    )


class UserRoleModel(Base):
    __tablename__ = "perm_user_roles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[str] = mapped_column(String(128))
    tenant_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    role_name: Mapped[str] = mapped_column(String(_NAME_LEN))

    __table_args__ = (
        UniqueConstraint(
            "user_id", "tenant_id", "role_name", name="uq_perm_user_roles_user_tenant_role"
        ),
        Index(
            "uq_perm_user_roles_host",
            "user_id",
            "role_name",
            unique=True,
            sqlite_where=text("tenant_id IS NULL"),
            postgresql_where=text("tenant_id IS NULL"),
        ),
        Index("ix_perm_user_roles_user_tenant", "user_id", "tenant_id"),
    )


class PermissionGrantModel(Base):
    __tablename__ = "perm_grants"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(_NAME_LEN))
    provider_name: Mapped[str] = mapped_column(String(64))
    provider_key: Mapped[str] = mapped_column(String(128))
    tenant_id: Mapped[str | None] = mapped_column(String(64), nullable=True)

    __table_args__ = (
        UniqueConstraint(
            "name",
            "provider_name",
            "provider_key",
            "tenant_id",
            name="uq_perm_grants_name_provider_tenant",
        ),
        Index(
            "uq_perm_grants_host",
            "name",
            "provider_name",
            "provider_key",
            unique=True,
            sqlite_where=text("tenant_id IS NULL"),
            postgresql_where=text("tenant_id IS NULL"),
        ),
        Index("ix_perm_grants_provider", "provider_name", "provider_key", "tenant_id"),
    )


def merge_metadata(target: MetaData) -> None:
    """Copy the permission tables (and indexes) into ``target``, e.g. your ``Base.metadata``.

    Call it before Alembic reads ``target_metadata`` so autogenerate sees the tables::

        # migrations/env.py
        from fastapi_permission_management.stores.sqlalchemy import merge_metadata
        from myapp.db import Base

        merge_metadata(Base.metadata)
        target_metadata = Base.metadata

    Safe to call more than once.
    """
    for table in metadata.tables.values():
        if table.key not in target.tables:
            table.to_metadata(target)
