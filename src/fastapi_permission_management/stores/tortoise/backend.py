"""The Tortoise backend: ``ctx`` is an optional :class:`TortoiseSession`.

Tortoise uses a global connection, so no ``session_dependency`` is needed.

* ``ctx`` is ``None``: every write is applied immediately (autocommit). ``commit`` does nothing
  and ``rollback`` **cannot undo** anything.
* ``ctx`` is a :class:`TortoiseSession` (use :func:`transaction_session` as the
  ``session_dependency``): the writes run in one ``in_transaction()``. ``commit`` commits and
  opens a fresh transaction; ``rollback`` rolls back and opens a fresh one. When the request
  ends, :func:`transaction_session` commits what is pending, or rolls it back if the request
  raised. The router's all-or-nothing ``PUT`` relies on this.
"""

from __future__ import annotations

import contextlib
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from tortoise.transactions import in_transaction

from fastapi_permission_management.stores.tortoise.stores import (
    TortoisePermissionGrantStore,
    TortoiseRoleStore,
    TortoiseUserRoleStore,
)


class _Rollback(Exception):
    """Passed to ``in_transaction()``'s exit to make it roll back."""


class TortoiseSession:
    """One unit of work: a Tortoise transaction that can be committed and restarted."""

    def __init__(self, connection_name: str | None = None) -> None:
        self._connection_name = connection_name
        self._cm: Any = None
        self.connection: Any = None

    async def begin(self) -> None:
        self._cm = in_transaction(self._connection_name)
        self.connection = await self._cm.__aenter__()

    async def _end(self, *, commit: bool) -> None:
        cm, self._cm, self.connection = self._cm, None, None
        if cm is None:
            return
        if commit:
            await cm.__aexit__(None, None, None)
        else:
            error = _Rollback()
            # Some Tortoise versions re-raise what they rolled back for.
            with contextlib.suppress(_Rollback):
                await cm.__aexit__(_Rollback, error, None)

    async def commit(self) -> None:
        await self._end(commit=True)
        await self.begin()

    async def rollback(self) -> None:
        await self._end(commit=False)
        await self.begin()

    async def close(self, *, commit: bool = False) -> None:
        """Release the connection, rolling back (default) or committing what is pending."""
        await self._end(commit=commit)


@asynccontextmanager
async def transaction_session(
    connection_name: str | None = None,
) -> AsyncIterator[TortoiseSession]:
    """Open a transaction for one request, like ``in_transaction()``.

    A normal exit commits whatever is uncommitted (so your own routes' writes persist); an
    exception, including an ``HTTPException`` raised in the request, rolls it back. Use it as
    (or inside) the ``session_dependency``::

        async def get_session():
            async with transaction_session() as session:
                yield session

    ``connection_name`` is the Tortoise connection; ``None`` uses the default one.
    """
    session = TortoiseSession(connection_name)
    await session.begin()
    try:
        yield session
    except BaseException:
        await session.close()
        raise
    await session.close(commit=True)


class TortoiseBackend:
    """Tortoise ORM. See the module docstring for the two transaction modes."""

    requires_session = False

    def grant_store(self, ctx: TortoiseSession | None = None) -> TortoisePermissionGrantStore:
        return TortoisePermissionGrantStore(ctx)

    def role_store(self, ctx: TortoiseSession | None = None) -> TortoiseRoleStore:
        return TortoiseRoleStore(ctx)

    def user_role_store(self, ctx: TortoiseSession | None = None) -> TortoiseUserRoleStore:
        return TortoiseUserRoleStore(ctx)

    async def commit(self, ctx: TortoiseSession | None = None) -> None:
        if ctx is not None:
            await ctx.commit()

    async def rollback(self, ctx: TortoiseSession | None = None) -> None:
        if ctx is not None:
            await ctx.rollback()
