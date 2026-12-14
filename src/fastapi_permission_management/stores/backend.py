"""The storage backend protocol and the in-memory backend.

A backend bundles the three stores with the transaction control the package needs
(``commit`` / ``rollback``). ``ctx`` is whatever the app's ``session_dependency`` yields:
the SQLAlchemy session for SQLAlchemy, ``None`` or a transaction handle for backends that use a
global connection.
"""

from __future__ import annotations

import copy
from typing import Any, Protocol, TypeVar

from fastapi_permission_management.stores.base import (
    PermissionGrantStore,
    RoleStore,
    UserRoleStore,
)
from fastapi_permission_management.stores.memory import (
    InMemoryPermissionGrantStore,
    InMemoryRoleStore,
    InMemoryUserRoleStore,
)

CtxT = TypeVar("CtxT", contravariant=True)


class StorageBackend(Protocol[CtxT]):
    """Everything the checker, manager, seeder and management router need from storage.

    The stores only write (flush); the package calls :meth:`commit` when a unit of work
    succeeds and :meth:`rollback` when it must be undone. ``requires_session`` says whether
    ``setup_permissions`` must be given a ``session_dependency`` for this backend.
    """

    requires_session: bool

    def grant_store(self, ctx: CtxT) -> PermissionGrantStore: ...

    def role_store(self, ctx: CtxT) -> RoleStore: ...

    def user_role_store(self, ctx: CtxT) -> UserRoleStore: ...

    async def commit(self, ctx: CtxT) -> None: ...

    async def rollback(self, ctx: CtxT) -> None: ...


class InMemoryBackend:
    """Process-local backend for tests and prototypes (``ctx`` is ignored; use ``None``).

    Data lives on the backend instance. ``commit`` saves a snapshot and ``rollback`` restores
    the last one, so the management router's all-or-nothing behaviour works. Anything written
    outside the router (a seeder run, ``manager.grant``) must be followed by
    ``await backend.commit(None)``, otherwise a later rollback discards it. There is no
    isolation between concurrent requests.
    """

    requires_session = False

    def __init__(self) -> None:
        self._grants = InMemoryPermissionGrantStore()
        self._roles = InMemoryRoleStore()
        self._user_roles = InMemoryUserRoleStore()
        self._committed: tuple[Any, Any, Any] = self._snapshot()

    def _snapshot(self) -> tuple[Any, Any, Any]:
        return (
            copy.deepcopy(self._grants.snapshot()),
            copy.deepcopy(self._roles.snapshot()),
            copy.deepcopy(self._user_roles.snapshot()),
        )

    def grant_store(self, ctx: Any = None) -> PermissionGrantStore:
        return self._grants

    def role_store(self, ctx: Any = None) -> RoleStore:
        return self._roles

    def user_role_store(self, ctx: Any = None) -> UserRoleStore:
        return self._user_roles

    async def commit(self, ctx: Any = None) -> None:
        self._committed = self._snapshot()

    async def rollback(self, ctx: Any = None) -> None:
        grants, roles, user_roles = copy.deepcopy(self._committed)
        self._grants.restore(grants)
        self._roles.restore(roles)
        self._user_roles.restore(user_roles)
