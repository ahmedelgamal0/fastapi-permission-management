"""The SQLAlchemy backend: ``ctx`` is the app's ``AsyncSession``."""

from __future__ import annotations

from sqlalchemy.ext.asyncio import AsyncSession

from fastapi_permission_management.stores.sqlalchemy.stores import (
    SqlAlchemyPermissionGrantStore,
    SqlAlchemyRoleStore,
    SqlAlchemyUserRoleStore,
)

#: The context type of :class:`SqlAlchemyBackend` (what ``session_dependency`` yields).
SqlAlchemySession = AsyncSession


def _session(ctx: object) -> AsyncSession:
    if not isinstance(ctx, AsyncSession):
        raise TypeError(
            "SqlAlchemyBackend needs an AsyncSession: pass `session_dependency=` (a dependency "
            f"yielding the app's AsyncSession) to setup_permissions(); got {type(ctx).__name__}."
        )
    return ctx


class SqlAlchemyBackend:
    """Default backend. The stores flush; ``commit`` / ``rollback`` act on the session."""

    requires_session = True

    def grant_store(self, ctx: AsyncSession) -> SqlAlchemyPermissionGrantStore:
        return SqlAlchemyPermissionGrantStore(_session(ctx))

    def role_store(self, ctx: AsyncSession) -> SqlAlchemyRoleStore:
        return SqlAlchemyRoleStore(_session(ctx))

    def user_role_store(self, ctx: AsyncSession) -> SqlAlchemyUserRoleStore:
        return SqlAlchemyUserRoleStore(_session(ctx))

    async def commit(self, ctx: AsyncSession) -> None:
        await _session(ctx).commit()

    async def rollback(self, ctx: AsyncSession) -> None:
        await _session(ctx).rollback()
