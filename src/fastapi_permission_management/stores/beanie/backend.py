"""The Beanie backend: ``ctx`` is an optional MongoDB client session.

* ``ctx`` is ``None`` (no ``session_dependency``): every write is applied immediately.
  ``commit`` does nothing and ``rollback`` **cannot undo** anything. Work on a standalone
  server (no replica set) is in this mode.
* ``ctx`` is a client session with a transaction open (use :func:`transaction_session` as the
  ``session_dependency``): writes are atomic. ``commit`` commits and opens a fresh transaction;
  ``rollback`` aborts and opens a fresh one. Needs a replica set (or mongos).
"""

from __future__ import annotations

import inspect
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi_permission_management.stores.beanie.stores import (
    BeaniePermissionGrantStore,
    BeanieRoleStore,
    BeanieUserRoleStore,
)

#: The context type of :class:`BeanieBackend` (a client session, or ``None``).
BeanieSession = Any


@asynccontextmanager
async def transaction_session(client: Any) -> AsyncIterator[BeanieSession]:
    """Open a client session with a transaction; abort whatever is uncommitted on exit.

    ``client`` is the ``AsyncMongoClient`` (or Motor client) passed to Beanie. Requires a
    replica set. Use it directly or wrap it in a FastAPI dependency::

        async def get_session():
            async with transaction_session(client) as session:
                yield session
    """
    # ``AsyncMongoClient.start_session()`` returns the session directly; Motor's is a coroutine.
    started = client.start_session()
    if inspect.isawaitable(started):
        started = await started
    async with started as session:
        await session.start_transaction()
        try:
            yield session
        finally:
            if session.in_transaction:
                await session.abort_transaction()


class BeanieBackend:
    """MongoDB via Beanie. See the module docstring for the two transaction modes."""

    requires_session = False

    def grant_store(self, ctx: BeanieSession = None) -> BeaniePermissionGrantStore:
        return BeaniePermissionGrantStore(ctx)

    def role_store(self, ctx: BeanieSession = None) -> BeanieRoleStore:
        return BeanieRoleStore(ctx)

    def user_role_store(self, ctx: BeanieSession = None) -> BeanieUserRoleStore:
        return BeanieUserRoleStore(ctx)

    async def commit(self, ctx: BeanieSession = None) -> None:
        if ctx is not None and ctx.in_transaction:
            await ctx.commit_transaction()
            await ctx.start_transaction()

    async def rollback(self, ctx: BeanieSession = None) -> None:
        if ctx is not None and ctx.in_transaction:
            await ctx.abort_transaction()
            await ctx.start_transaction()
