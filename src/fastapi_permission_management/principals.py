"""Combining several ways of authenticating (users, API keys, ...) on the same routes."""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable
from typing import Any

from fastapi import Depends

from fastapi_permission_management.principal import CurrentPrincipal


def first_principal(
    *dependencies: Callable[..., Any],
) -> Callable[..., Awaitable[CurrentPrincipal | None]]:
    """Principal dependency returning the first non-``None`` result of ``dependencies``.

    Use it to accept users (JWT, session, fastapi-users) **and** API keys on one app::

        setup_permissions(app, ..., principal_dependency=first_principal(user, api_key))

    Each dependency is a normal FastAPI sub-dependency, so its OpenAPI security scheme stays
    in the docs. FastAPI resolves all of them on every request; each must return ``None``
    when its credential is absent (for example ``auto_error=False`` on the security class)
    instead of raising, otherwise the later ones are never tried. An exception a dependency
    raises passes through unchanged.
    """
    if not dependencies:
        raise ValueError("first_principal() needs at least one dependency.")
    names = [f"principal_{i}" for i in range(len(dependencies))]

    async def dependency(**resolved: Any) -> CurrentPrincipal | None:
        for name in names:
            principal: CurrentPrincipal | None = resolved[name]
            if principal is not None:
                return principal
        return None

    params = [
        inspect.Parameter(
            name, inspect.Parameter.KEYWORD_ONLY, default=Depends(dep), annotation=Any
        )
        for name, dep in zip(names, dependencies, strict=True)
    ]
    setattr(dependency, "__signature__", inspect.Signature(params))  # noqa: B010
    return dependency
