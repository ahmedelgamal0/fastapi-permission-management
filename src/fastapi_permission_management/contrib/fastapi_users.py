"""Optional `fastapi-users <https://github.com/fastapi-users/fastapi-users>`_ integration.

``pip install "fastapi-permission-management[fastapi-users]"``

fastapi-users authenticates; this package authorizes. Two pieces, both thin:

* :func:`principal_dependency` turns the fastapi-users current user into a
  :class:`CurrentPrincipal`, for ``setup_permissions(..., principal_dependency=...)``.
* :class:`PermissionsUserManagerMixin` gives new users the default roles and cleans up a
  deleted user's role assignments and direct grants.

Nothing in the core package imports this module or fastapi-users.
"""

from __future__ import annotations

import inspect
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING, Any

from fastapi import Depends

from fastapi_permission_management.cache import PermissionCache
from fastapi_permission_management.events import (
    EventBuffer,
    EventDispatcher,
    PermissionRevoked,
    UserRolesChanged,
)
from fastapi_permission_management.principal import CurrentPrincipal
from fastapi_permission_management.stores.sqlalchemy import SqlAlchemyBackend
from fastapi_permission_management.value_providers import USER_PROVIDER

if TYPE_CHECKING:
    from fastapi import Request
    from fastapi_users import FastAPIUsers

    from fastapi_permission_management.setup import PermissionsModule
    from fastapi_permission_management.stores.backend import StorageBackend
    from fastapi_permission_management.stores.sqlalchemy import SqlAlchemySession

_DEFAULT_BACKEND = SqlAlchemyBackend()

try:
    import fastapi_users as _fastapi_users  # noqa: F401
except ImportError as exc:  # pragma: no cover - exercised by a sys.modules-patching test
    raise ImportError(
        "fastapi_permission_management.contrib.fastapi_users requires the 'fastapi-users' "
        'extra: pip install "fastapi-permission-management[fastapi-users]"'
    ) from exc

__all__ = ["PermissionsUserManagerMixin", "principal_dependency"]


def principal_dependency(
    fastapi_users: FastAPIUsers[Any, Any],
    *,
    active: bool = True,
    verified: bool = False,
    superuser_role: str | None = None,
    tenant_getter: Callable[[Any], str | None] | None = None,
    roles_getter: Callable[[Any], Iterable[str]] | None = None,
) -> Callable[..., Awaitable[CurrentPrincipal | None]]:
    """Build a principal dependency from a ``FastAPIUsers`` instance.

    Anonymous requests, and users that are inactive (``active=True``) or unverified
    (``verified=True``), yield ``None``, so the permission dependencies answer 401 themselves.

    ``superuser_role`` adds that role name to every ``is_superuser`` user; ``roles_getter``
    returns role names the app stores on the user; ``tenant_getter`` maps a user to its tenant
    (fastapi-users has none; default is the host). Roles on the principal are only used with
    ``role_source="principal"`` (the default) or ``"both"`` in ``setup_permissions``.
    """
    current_user = fastapi_users.current_user(optional=True, active=active, verified=verified)

    async def dependency(user: Any = Depends(current_user)) -> CurrentPrincipal | None:
        if user is None:
            return None
        roles: list[str] = list(roles_getter(user)) if roles_getter is not None else []
        if superuser_role is not None and getattr(user, "is_superuser", False):
            roles.append(superuser_role)
        return CurrentPrincipal(
            user_id=str(user.id),
            roles=list(dict.fromkeys(roles)),
            tenant_id=tenant_getter(user) if tenant_getter is not None else None,
        )

    return dependency


def _is_sqlalchemy_user_db(user_db: Any) -> bool:
    try:
        from fastapi_users_db_sqlalchemy import SQLAlchemyUserDatabase
    except ImportError:
        return False
    return isinstance(user_db, SQLAlchemyUserDatabase)


class PermissionsUserManagerMixin:
    """``UserManager`` mixin: default roles on register, cleanup on delete.

    Put it **before** the fastapi-users base classes. If the app overrides
    ``on_after_register`` / ``on_after_delete`` in the same class, call ``super()`` there::

        class UserManager(PermissionsUserManagerMixin, UUIDIDMixin, BaseUserManager[User, UUID]):
            permissions_cache = cache  # the cache given to setup_permissions

    Configuration (class attributes, all optional):

    * ``permissions_module``: the ``PermissionsModule`` returned by ``setup_permissions``. Its
      backend is used for all store access, so any storage backend works. Backends that need no
      session (``requires_session = False``, such as ``InMemoryBackend``) get a ``None`` context
      and ignore the two session settings below. Unset, the SQLAlchemy backend is assumed.
    * ``permissions_tenant_getter``: ``user -> tenant_id`` (default: host).
    * ``permissions_cache``: invalidated when a user's direct grants are deleted (default: the
      module's cache).
    * ``permissions_session_factory``: a zero-argument callable returning a SQLAlchemy session
      (for example an ``async_sessionmaker``). If unset, ``user_db.session`` is used when the user
      database is ``SQLAlchemyUserDatabase``; any other user database requires the factory.

    **Commits.** The package's stores only flush. This mixin owns the unit of work of its hooks:
    it commits at the end of each hook (on ``user_db.session``, which fastapi-users has already
    committed the user on; or on its own session from the factory), and rolls back on errors.
    """

    permissions_module: PermissionsModule | None = None
    permissions_tenant_getter: Callable[[Any], str | None] | None = None
    permissions_cache: PermissionCache | None = None
    permissions_session_factory: Callable[[], SqlAlchemySession] | None = None

    def _permissions_backend(self) -> StorageBackend[Any]:
        module = type(self).permissions_module
        return module.backend if module is not None else _DEFAULT_BACKEND

    def _permissions_cache(self) -> PermissionCache | None:
        cache = type(self).permissions_cache
        if cache is None:
            module = type(self).permissions_module
            cache = module.cache if module is not None else None
        return cache

    def _permissions_events(self) -> EventBuffer:
        """A buffer into the module's handlers (inert without a module); the actor is unknown."""
        module = type(self).permissions_module
        return (module.events if module is not None else EventDispatcher()).buffer(None)

    def _permissions_tenant(self, user: Any) -> str | None:
        # Read through the class: a plain function stored on it must not bind to ``self``.
        getter = type(self).permissions_tenant_getter
        return getter(user) if getter is not None else None

    @asynccontextmanager
    async def _permissions_session(self, backend: StorageBackend[Any]) -> AsyncIterator[Any]:
        if not backend.requires_session:
            try:
                yield None
                await backend.commit(None)
            except BaseException:
                await backend.rollback(None)
                raise
            return
        factory = type(self).permissions_session_factory
        if factory is not None:
            async with factory() as session:
                try:
                    yield session
                    await backend.commit(session)
                except BaseException:
                    await backend.rollback(session)
                    raise
            return
        user_db: Any = getattr(self, "user_db", None)
        if not _is_sqlalchemy_user_db(user_db):
            raise RuntimeError(
                "PermissionsUserManagerMixin needs a database session: use "
                "SQLAlchemyUserDatabase, or set `permissions_session_factory` on the user manager."
            )
        shared: SqlAlchemySession = user_db.session
        try:
            yield shared
            await backend.commit(shared)
        except BaseException:
            await backend.rollback(shared)
            raise

    async def on_after_register(self, user: Any, request: Request | None = None) -> None:
        """Assign every ``is_default`` role of the user's tenant, then run the app's hook."""
        tenant_id = self._permissions_tenant(user)
        backend = self._permissions_backend()
        events = self._permissions_events()
        async with self._permissions_session(backend) as session:
            defaults = await backend.role_store(session).list_default(tenant_id)
            if defaults:
                store = backend.user_role_store(session)
                user_id = str(user.id)
                current = await store.get_roles(user_id, tenant_id)
                names = list(dict.fromkeys([*current, *(r.name for r in defaults)]))
                await store.set_roles(user_id, tenant_id, names)
                added = tuple(n for n in names if n not in current)
                if added:
                    events.record(
                        UserRolesChanged, tenant_id=tenant_id, user_id=user_id, added=added
                    )
        await events.flush()  # after the commit
        parent: Any = super()
        hook = getattr(parent, "on_after_register", None)
        if hook is not None:
            await _maybe_await(hook(user, request))

    async def on_after_delete(self, user: Any, request: Request | None = None) -> None:
        """Remove the user's role assignments and direct grants, then run the app's hook."""
        tenant_id = self._permissions_tenant(user)
        user_id = str(user.id)
        backend = self._permissions_backend()
        events = self._permissions_events()
        async with self._permissions_session(backend) as session:
            role_store = backend.user_role_store(session)
            grant_store = backend.grant_store(session)
            roles = await role_store.get_roles(user_id, tenant_id)
            grants = await grant_store.get_grants(USER_PROVIDER, user_id, tenant_id)
            await role_store.delete_all_for_user(user_id, tenant_id)
            await grant_store.delete_all_for_provider(USER_PROVIDER, user_id, tenant_id)
            if roles:
                events.record(
                    UserRolesChanged,
                    tenant_id=tenant_id,
                    user_id=user_id,
                    removed=tuple(sorted(roles)),
                )
            for grant in grants:
                events.record(
                    PermissionRevoked,
                    tenant_id=tenant_id,
                    name=grant.name,
                    provider_name=USER_PROVIDER,
                    provider_key=user_id,
                )
        await events.flush()  # after the commit
        # After the commit, so a concurrent check cannot re-cache the old grants.
        cache = self._permissions_cache()
        if cache is not None:
            await cache.invalidate(USER_PROVIDER, user_id, tenant_id)
        parent: Any = super()
        hook = getattr(parent, "on_after_delete", None)
        if hook is not None:
            await _maybe_await(hook(user, request))


async def _maybe_await(value: Any) -> None:
    if inspect.isawaitable(value):
        await value
