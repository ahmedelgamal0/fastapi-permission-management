"""SQLAlchemy store for API keys: table ``perm_api_keys`` (mode B only).

The table has its own :data:`metadata`, so apps that never use built-in keys get no new table.
Create it with :func:`create_api_keys_table` or merge it into your Alembic metadata with
:func:`merge_api_keys_metadata`.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import JSON, DateTime, MetaData, String, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine, AsyncSession
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from fastapi_permission_management.api_keys.store import ApiKey

metadata = MetaData()


class Base(DeclarativeBase):
    metadata = metadata


class ApiKeyModel(Base):
    __tablename__ = "perm_api_keys"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    prefix: Mapped[str] = mapped_column(String(16), unique=True, index=True)
    key_hash: Mapped[str] = mapped_column("hash", String(64))
    name: Mapped[str] = mapped_column(String(256))
    client_id: Mapped[str] = mapped_column(String(128))
    tenant_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    roles: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    owner_user_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


def _utc(value: datetime | None) -> datetime | None:
    """SQLite returns naive datetimes; everything we store is UTC."""
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def _to_key(row: ApiKeyModel) -> ApiKey:
    created = _utc(row.created_at)
    assert created is not None
    return ApiKey(
        id=row.id,
        prefix=row.prefix,
        key_hash=row.key_hash,
        name=row.name,
        client_id=row.client_id,
        tenant_id=row.tenant_id,
        roles=list(row.roles or []),
        owner_user_id=row.owner_user_id,
        created_at=created,
        expires_at=_utc(row.expires_at),
        revoked_at=_utc(row.revoked_at),
        last_used_at=_utc(row.last_used_at),
    )


async def create_api_keys_table(bind: AsyncEngine | AsyncConnection) -> None:
    """Create ``perm_api_keys`` if it does not exist (quick starts and tests)."""
    if isinstance(bind, AsyncEngine):
        async with bind.begin() as conn:
            await conn.run_sync(metadata.create_all)
    else:
        await bind.run_sync(metadata.create_all)


def merge_api_keys_metadata(target: MetaData) -> None:
    """Copy the API key table into ``target`` (your ``Base.metadata``) for Alembic."""
    for table in metadata.tables.values():
        if table.key not in target.tables:
            table.to_metadata(target)


class SqlAlchemyApiKeyStore:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def add(self, key: ApiKey) -> ApiKey:
        row = ApiKeyModel(
            id=key.id,
            prefix=key.prefix,
            key_hash=key.key_hash,
            name=key.name,
            client_id=key.client_id,
            tenant_id=key.tenant_id,
            roles=list(key.roles),
            owner_user_id=key.owner_user_id,
            created_at=key.created_at,
            expires_at=key.expires_at,
            revoked_at=key.revoked_at,
            last_used_at=key.last_used_at,
        )
        try:
            # A savepoint: a prefix collision undoes only this insert, not the caller's work.
            async with self._session.begin_nested():
                self._session.add(row)
                await self._session.flush()
        except IntegrityError as exc:
            raise ValueError(f"API key prefix {key.prefix!r} already exists.") from exc
        return key

    async def get_by_prefix(self, prefix: str) -> ApiKey | None:
        row = (
            await self._session.execute(select(ApiKeyModel).where(ApiKeyModel.prefix == prefix))
        ).scalar_one_or_none()
        return _to_key(row) if row is not None else None

    async def list(self, tenant_id: str | None) -> list[ApiKey]:
        tenant_col: Any = ApiKeyModel.tenant_id
        clause = tenant_col.is_(None) if tenant_id is None else tenant_col == tenant_id
        rows = await self._session.execute(
            select(ApiKeyModel).where(clause).order_by(ApiKeyModel.created_at, ApiKeyModel.id)
        )
        return [_to_key(r) for r in rows.scalars()]

    async def get(self, key_id: str, tenant_id: str | None) -> ApiKey | None:
        row = await self._session.get(ApiKeyModel, key_id, populate_existing=True)
        if row is None or row.tenant_id != tenant_id:
            return None
        return _to_key(row)

    async def revoke(self, key_id: str, tenant_id: str | None, at: datetime) -> bool:
        # One conditional UPDATE: of two concurrent revokes only one sees rowcount 1.
        tenant_col: Any = ApiKeyModel.tenant_id
        clause = tenant_col.is_(None) if tenant_id is None else tenant_col == tenant_id
        result: Any = await self._session.execute(
            update(ApiKeyModel)
            .where(ApiKeyModel.id == key_id, clause, ApiKeyModel.revoked_at.is_(None))
            .values(revoked_at=at)
            .execution_options(synchronize_session="fetch")
        )
        return bool(result.rowcount)

    async def touch(self, key_id: str, at: datetime) -> None:
        await self._session.execute(
            update(ApiKeyModel).where(ApiKeyModel.id == key_id).values(last_used_at=at)
        )
