"""Wiring: ``setup_permissions(app, ...)``."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable, Iterable, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any

import fastapi.routing
from fastapi import APIRouter, FastAPI
from fastapi.dependencies.models import Dependant
from fastapi.routing import APIRoute
from sqlalchemy.ext.asyncio import AsyncSession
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
from fastapi_permission_management.exceptions import RoutePermissionError
from fastapi_permission_management.manager import PermissionManager
from fastapi_permission_management.seed import PermissionDataSeeder
from fastapi_permission_management.stores.sqlalchemy import (
    SqlAlchemyPermissionGrantStore,
    SqlAlchemyRoleStore,
    SqlAlchemyUserRoleStore,
)
from fastapi_permission_management.value_providers import (
    ClientPermissionValueProvider,
    PermissionValueProvider,
    RolePermissionValueProvider,
    RoleSource,
    UserPermissionValueProvider,
)

ValueProviderFactory = Callable[[AsyncSession], Sequence[PermissionValueProvider]]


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


@dataclass
class PermissionsModule:
    """Everything wired by :func:`setup_permissions`; stored at ``app.state.permissions``."""

    definitions: PermissionDefinitionManager
    cache: PermissionCache | None
    role_source: RoleSource
    value_providers: ValueProviderFactory | None = None

    def create_providers(self, session: AsyncSession) -> list[PermissionValueProvider]:
        if self.value_providers is not None:
            return list(self.value_providers(session))
        grants = SqlAlchemyPermissionGrantStore(session)
        return [
            UserPermissionValueProvider(grants),
            RolePermissionValueProvider(
                grants, SqlAlchemyUserRoleStore(session), role_source=self.role_source
            ),
            ClientPermissionValueProvider(grants),
        ]

    def create_checker(self, session: AsyncSession) -> PermissionChecker:
        return PermissionChecker(self.definitions, self.create_providers(session), self.cache)

    def create_manager(self, session: AsyncSession) -> PermissionManager:
        return PermissionManager(
            self.definitions, SqlAlchemyPermissionGrantStore(session), self.cache
        )

    def create_seeder(
        self,
        session: AsyncSession,
        *,
        admin_role: str = "admin",
        static_roles: Sequence[str] = (),
    ) -> PermissionDataSeeder:
        return PermissionDataSeeder(
            self.definitions,
            SqlAlchemyRoleStore(session),
            SqlAlchemyPermissionGrantStore(session),
            self.cache,
            admin_role=admin_role,
            static_roles=static_roles,
        )

    def create_role_store(self, session: AsyncSession) -> SqlAlchemyRoleStore:
        return SqlAlchemyRoleStore(session)

    def create_user_role_store(self, session: AsyncSession) -> SqlAlchemyUserRoleStore:
        return SqlAlchemyUserRoleStore(session)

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
    session_dependency: Callable[..., Any],
    cache: PermissionCache | None = None,
    role_source: RoleSource = "principal",
    value_providers: ValueProviderFactory | None = None,
) -> PermissionsModule:
    """Wire permissions into ``app``.

    ``principal_dependency`` returns a ``CurrentPrincipal`` (or ``None`` when anonymous) and
    ``session_dependency`` yields the app's ``AsyncSession``; both are the app's own
    dependencies and are registered through ``app.dependency_overrides``.
    ``value_providers`` is an optional factory ``session -> providers`` replacing the default
    User, Role, Client chain. Routes are scanned at startup (and by ``validate_routes``);
    undefined permissions raise ``RoutePermissionError``.
    """
    all_providers = list(providers)
    if not any(isinstance(p, PermissionManagementPermissions) for p in all_providers):
        all_providers.append(PermissionManagementPermissions())  # guards the management router
    module = PermissionsModule(
        definitions=PermissionDefinitionManager(all_providers),
        cache=cache,
        role_source=role_source,
        value_providers=value_providers,
    )
    app.state.permissions = module
    app.dependency_overrides[_principal_placeholder] = principal_dependency
    app.dependency_overrides[_session_placeholder] = session_dependency

    original = app.router.lifespan_context

    @asynccontextmanager
    async def lifespan(application: Any) -> AsyncIterator[Any]:
        module.validate_routes(app)
        async with original(application) as state:
            yield state

    app.router.lifespan_context = lifespan
    return module
