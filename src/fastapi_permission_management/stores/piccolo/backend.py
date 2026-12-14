"""The Piccolo backend: ``ctx`` is an optional :class:`PiccoloSession`.

Piccolo finds its engine through ``piccolo_conf.py``, so no ``session_dependency`` is needed.

* ``ctx`` is ``None``: every write is applied immediately (autocommit). ``commit`` does nothing
  and ``rollback`` **cannot undo** anything.
* ``ctx`` is a :class:`PiccoloSession` (use :func:`transaction_session` as the
  ``session_dependency``): the writes run in one ``engine.transaction()``. ``commit`` commits and
  opens a fresh transaction; ``rollback`` rolls back and opens a fresh one. When the request
  ends, :func:`transaction_session` commits what is pending, or rolls it back if the request
  raised. The router's all-or-nothing ``PUT`` relies on this.

Piccolo keeps the current transaction in a context variable, so the session must be opened in
the same task that runs the queries (FastAPI's ``yield`` dependencies are).
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi_permission_management.stores.piccolo.models import RoleTable
from fastapi_permission_management.stores.piccolo.stores import (
    PiccoloPermissionGrantStore,
    PiccoloRoleStore,
    PiccoloUserRoleStore,
)


class PiccoloSession:
    """One unit of work: a Piccolo transaction that can be committed and restarted."""

    def __init__(self, engine: Any = None) -> None:
        #: The Piccolo engine; ``None`` uses the one of the package's tables.
        self._engine = engine
        self._transaction: Any = None

    async def begin(self) -> None:
        engine = self._engine if self._engine is not None else RoleTable._meta.db
        transaction = engine.transaction(allow_nested=False)
        await transaction.__aenter__()
        self._transaction = transaction

    async def _end(self, *, commit: bool) -> None:
        transaction, self._transaction = self._transaction, None
        if transaction is None:
            return
        if commit:
            await transaction.commit()
        else:
            await transaction.rollback()
        # Both flags are set now, so leaving only closes the connection and resets the context.
        await transaction.__aexit__(None, None, None)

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
async def transaction_session(engine: Any = None) -> AsyncIterator[PiccoloSession]:
    """Open a transaction for one request, like ``engine.transaction()``.

    A normal exit commits whatever is uncommitted (so your own routes' writes persist); an
    exception, including an ``HTTPException`` raised in the request, rolls it back. Use it as
    (or inside) the ``session_dependency``::

        async def get_session():
            async with transaction_session() as session:
                yield session

    ``engine`` is the Piccolo engine; ``None`` uses the package tables' engine (from
    ``piccolo_conf.py``).
    """
    session = PiccoloSession(engine)
    await session.begin()
    try:
        yield session
    except BaseException:
        await session.close()
        raise
    await session.close(commit=True)


class PiccoloBackend:
    """Piccolo ORM. See the module docstring for the two transaction modes."""

    requires_session = False

    def grant_store(self, ctx: PiccoloSession | None = None) -> PiccoloPermissionGrantStore:
        return PiccoloPermissionGrantStore(ctx)

    def role_store(self, ctx: PiccoloSession | None = None) -> PiccoloRoleStore:
        return PiccoloRoleStore(ctx)

    def user_role_store(self, ctx: PiccoloSession | None = None) -> PiccoloUserRoleStore:
        return PiccoloUserRoleStore(ctx)

    async def commit(self, ctx: PiccoloSession | None = None) -> None:
        if ctx is not None:
            await ctx.commit()

    async def rollback(self, ctx: PiccoloSession | None = None) -> None:
        if ctx is not None:
            await ctx.rollback()
