"""Wiring: ``setup_permissions(app, ...)``."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable, Iterable, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any

import fastapi.routing
from fastapi import APIRouter, FastAPI
from fastapi.dependencies.models import Dependant
from fastapi.dependencies.utils import get_dependant
from fastapi.encoders import jsonable_encoder
from fastapi.routing import APIRoute
from fastapi.security.base import SecurityBase
from starlette.routing import BaseRoute, Mount

from fastapi_permission_management.api.permissions import PermissionManagementPermissions
from fastapi_permission_management.cache import PermissionCache
from fastapi_permission_management.checker import PermissionChecker
from fastapi_permission_management.definition_manager import PermissionDefinitionManager
from fastapi_permission_management.definitions import PermissionDefinitionProvider
from fastapi_permission_management.dependencies import (
    PERMISSION_NAMES_ATTR,
    _principal_placeholder,
    _session_placeholder,
)
from fastapi_permission_management.events import EventBuffer, EventDispatcher, EventHandler
from fastapi_permission_management.exceptions import RoutePermissionError
from fastapi_permission_management.manager import PermissionManager
from fastapi_permission_management.seed import PermissionDataSeeder
from fastapi_permission_management.stores.backend import StorageBackend
from fastapi_permission_management.stores.base import RoleStore, UserRoleStore
from fastapi_permission_management.value_providers import (
    ClientPermissionValueProvider,
    PermissionValueProvider,
    RolePermissionValueProvider,
    RoleSource,
    UserPermissionValueProvider,
)

#: ``ctx -> providers``; ``ctx`` is what the session dependency yields.
ValueProviderFactory = Callable[[Any], Sequence[PermissionValueProvider]]


def _default_backend() -> StorageBackend[Any]:
    from fastapi_permission_management.stores.sqlalchemy import SqlAlchemyBackend

    return SqlAlchemyBackend()


async def _no_session() -> None:
    """Default session dependency for backends that need no per-request context."""
    return None


def _required_names(dependant: Dependant) -> Iterable[str]:
    call = dependant.call
    names = getattr(call, PERMISSION_NAMES_ATTR, None) if call is not None else None
    if names:
        yield from names
    for sub in dependant.dependencies:
        yield from _required_names(sub)


def _iter_api_routes(routes: Sequence[BaseRoute]) -> Iterable[tuple[str, Iterable[str], Dependant]]:
    """Yield ``(path, methods, dependant)`` of every API route, including included routers.

    Newer FastAPI versions keep included routers lazy (``iter_route_contexts`` resolves
    them with their prefix and dependencies); older ones flatten them into ``app.routes``.
    """
    resolve: Any = getattr(fastapi.routing, "iter_route_contexts", None)
    entries: Iterable[tuple[BaseRoute, Any]]
    if resolve is not None:
        entries = ((rc.original_route, rc) for rc in resolve(routes))
    else:
        entries = ((route, route) for route in routes)
    for route, effective in entries:
        if isinstance(route, APIRoute):
            yield effective.path, effective.methods or (), effective.dependant
        elif isinstance(route, Mount):
            yield from _iter_api_routes(getattr(route.app, "routes", []))


def _uses_call(dependant: Dependant, call: Callable[..., Any]) -> bool:
    return dependant.call is call or any(_uses_call(sub, call) for sub in dependant.dependencies)


def _security_schemes(dependant: Dependant) -> Iterable[SecurityBase]:
    if isinstance(dependant.call, SecurityBase):
        yield dependant.call
    for sub in dependant.dependencies:
        yield from _security_schemes(sub)


def _document_principal_security(app: FastAPI, principal_dependency: Callable[..., Any]) -> None:
    """Show the security schemes of ``principal_dependency`` in OpenAPI.

    The principal is wired through ``dependency_overrides``, which FastAPI's schema generation
    ignores, so without this its ``APIKeyHeader`` / ``OAuth2...`` schemes would be invisible.
    Every scheme becomes an alternative requirement (``first_principal`` accepts any one).
    """
    schemes = {
        s.scheme_name: jsonable_encoder(s.model, by_alias=True, exclude_none=True)
        for s in _security_schemes(get_dependant(path="", call=principal_dependency))
    }
    if not schemes:
        return
    original = app.openapi
    patched: set[int] = set()

    def openapi() -> dict[str, Any]:
        schema = original()
        if id(schema) not in patched:
            patched.add(id(schema))
            schema.setdefault("components", {}).setdefault("securitySchemes", {}).update(schemes)
            for path, methods, dependant in _iter_api_routes(app.routes):
                if not _uses_call(dependant, _principal_placeholder):
                    continue
                for method in methods:
                    operation = schema.get("paths", {}).get(path, {}).get(method.lower())
                    if operation is not None:
                        operation.setdefault("security", []).extend({n: []} for n in schemes)
        return schema

    app.openapi = openapi  # type: ignore[method-assign]


@dataclass
class PermissionsModule:
    """Everything wired by :func:`setup_permissions`; stored at ``app.state.permissions``."""

    definitions: PermissionDefinitionManager
    cache: PermissionCache | None
    role_source: RoleSource
    value_providers: ValueProviderFactory | None = None
    backend: StorageBackend[Any] = field(default_factory=_default_backend)
    events: EventDispatcher = field(default_factory=EventDispatcher)

    # ``session`` is the backend context: whatever the session dependency yields
    # (the SQLAlchemy session for SQLAlchemy, ``None`` for backends without one).

    def create_providers(self, session: Any = None) -> list[PermissionValueProvider]:
        if self.value_providers is not None:
            return list(self.value_providers(session))
        grants = self.backend.grant_store(session)
        return [
            UserPermissionValueProvider(grants),
            RolePermissionValueProvider(
                grants,
                self.backend.user_role_store(session),
                self.backend.role_store(session),
                role_source=self.role_source,
            ),
            ClientPermissionValueProvider(grants),
        ]

    def create_checker(self, session: Any = None) -> PermissionChecker:
        return PermissionChecker(self.definitions, self.create_providers(session), self.cache)

    def create_manager(
        self, session: Any = None, *, events: EventBuffer | None = None
    ) -> PermissionManager:
        """A manager; pass ``events`` (``module.events.buffer(actor)``) to record events.

        Flush the buffer after you commit; without a buffer no events are emitted.
        """
        return PermissionManager(
            self.definitions, self.backend.grant_store(session), self.cache, events
        )

    def create_seeder(
        self,
        session: Any = None,
        *,
        admin_role: str = "admin",
        static_roles: Sequence[str] = (),
        events: EventBuffer | None = None,
    ) -> PermissionDataSeeder:
        return PermissionDataSeeder(
            self.definitions,
            self.backend.role_store(session),
            self.backend.grant_store(session),
            self.cache,
            admin_role=admin_role,
            static_roles=static_roles,
            events=events,
        )

    def create_role_store(self, session: Any = None) -> RoleStore:
        return self.backend.role_store(session)

    def create_user_role_store(self, session: Any = None) -> UserRoleStore:
        return self.backend.user_role_store(session)

    @property
    def router(self) -> APIRouter:
        """The management router (include it with ``app.include_router``).

        Every endpoint is protected by the ``PermissionManagement.*`` permissions.
        """
        from fastapi_permission_management.api.router import get_permissions_router

        return get_permissions_router(self.role_source)

    def validate_routes(self, app: FastAPI) -> None:
        """Raise ``RoutePermissionError`` naming every route using an undefined permission."""
        problems: list[tuple[str, str]] = []
        for path, route_methods, dependant in _iter_api_routes(app.routes):
            where = f"{','.join(sorted(route_methods))} {path}"
            for name in dict.fromkeys(_required_names(dependant)):
                if self.definitions.get_or_none(name) is None:
                    problems.append((where, name))
        if problems:
            raise RoutePermissionError(problems)


def setup_permissions(
    app: FastAPI,
    providers: Sequence[PermissionDefinitionProvider],
    principal_dependency: Callable[..., Any],
    session_dependency: Callable[..., Any] | None = None,
    cache: PermissionCache | None = None,
    role_source: RoleSource = "principal",
    value_providers: ValueProviderFactory | None = None,
    backend: StorageBackend[Any] | None = None,
    event_handlers: Iterable[EventHandler] = (),
) -> PermissionsModule:
    """Wire permissions into ``app``.

    ``principal_dependency`` returns a ``CurrentPrincipal`` (or ``None`` when anonymous) and
    ``session_dependency`` yields the backend context (for the default SQLAlchemy backend the
    app's SQLAlchemy session); both are the app's own dependencies and are registered through
    ``app.dependency_overrides``. ``backend`` selects the storage (default
    ``SqlAlchemyBackend()``, which requires ``session_dependency``); backends without a
    per-request context may omit ``session_dependency``, which then yields ``None``.
    ``value_providers`` is an optional factory ``ctx -> providers`` replacing the default
    User, Role, Client chain. Routes are scanned at startup (and by ``validate_routes``);
    undefined permissions raise ``RoutePermissionError``. ``event_handlers`` receive every
    permission event after its change committed (``async def handler(event)``, or sync); see
    :mod:`fastapi_permission_management.events`.
    """
    if backend is None:
        backend = _default_backend()
    if session_dependency is None and backend.requires_session:
        raise ValueError(
            f"session_dependency is required with {type(backend).__name__} (it needs a "
            "session); pass it, or use a backend that needs no session."
        )
    all_providers = list(providers)
    if not any(isinstance(p, PermissionManagementPermissions) for p in all_providers):
        all_providers.append(PermissionManagementPermissions())  # guards the management router
    module = PermissionsModule(
        definitions=PermissionDefinitionManager(all_providers),
        cache=cache,
        role_source=role_source,
        value_providers=value_providers,
        backend=backend,
        events=EventDispatcher(event_handlers),
    )
    app.state.permissions = module
    app.dependency_overrides[_principal_placeholder] = principal_dependency
    _document_principal_security(app, principal_dependency)
    app.dependency_overrides[_session_placeholder] = (
        session_dependency if session_dependency is not None else _no_session
    )

    original = app.router.lifespan_context

    @asynccontextmanager
    async def lifespan(application: Any) -> AsyncIterator[Any]:
        module.validate_routes(app)
        async with original(application) as state:
            yield state

    app.router.lifespan_context = lifespan
    return module
